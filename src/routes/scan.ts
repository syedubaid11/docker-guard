import { Router, Request, Response } from 'express';
import { prisma } from '../lib/prisma';
import { scanQueue } from '../queues/scanQueue';
import { requireAuth } from '../middleware/auth';
import { askAssistant, type ChatMessage } from '../lib/assistant';

const scanRouter = Router();

// All scan routes require auth.
scanRouter.use(requireAuth);

// Enqueue a scan for the authenticated user. Returns 202 + scanId.
scanRouter.post('/', async (req: Request, res: Response) => {
  const { image } = req.body as { image?: string };
  const userId = req.user!.id;

  if (!image || typeof image !== 'string') {
    return res.status(400).json({ message: 'image is required' });
  }

  if (!/^[a-zA-Z0-9._\-\/:@]+$/.test(image)) {
    return res.status(400).json({ message: 'invalid image reference' });
  }

  try {
    const scan = await prisma.scan.create({ data: { image, userId } });
    // Use the scan id as the job id: BullMQ's own counter restarts at 1 when Redis is reset,
    // which collides with jobIds already saved (jobId is @unique).
    const job = await scanQueue.add('scan', { scanId: scan.id, image }, { jobId: scan.id });
    await prisma.scan.update({
      where: { id: scan.id },
      data: { jobId: job.id ?? null },
    });

    return res.status(202).json({ scanId: scan.id, status: scan.status });
  } catch (err) {
    console.error('failed to enqueue scan:', err);
    return res.status(500).json({ message: 'failed to enqueue scan' });
  }
});

// Poll a single scan — only the owner can read it.
scanRouter.get('/:scanId', async (req: Request, res: Response) => {
  const scanId = String(req.params.scanId);
  try {
    const scan = await prisma.scan.findUnique({
      where: { id: scanId },
      // "Fix First" order: highest exploit risk first; unscored ones (no CVSS vector) last.
      include: { vulnerabilities: { orderBy: { riskScore: { sort: 'desc', nulls: 'last' } } } },
    });

    if (!scan) return res.status(404).json({ message: 'scan not found' });
    if (scan.userId !== req.user!.id) {
      return res.status(403).json({ message: 'forbidden' });
    }

    return res.status(200).json(scan);
  } catch {
    return res.status(500).json({ message: 'failed to fetch scan' });
  }
});

// AI Security Assistant: chat about one finished scan. Body: { messages: [{ role, content }] }, last one from the user.
scanRouter.post('/:scanId/chat', async (req: Request, res: Response) => {
  const { messages } = req.body as { messages?: unknown };
  const valid =
    Array.isArray(messages) &&
    messages.length > 0 &&
    messages.length <= 20 &&
    messages.every(
      (m) =>
        (m?.role === 'user' || m?.role === 'assistant') &&
        typeof m.content === 'string' &&
        m.content.trim().length > 0 &&
        m.content.length <= 2000,
    ) &&
    messages[messages.length - 1].role === 'user';
  if (!valid) {
    return res.status(400).json({ message: 'messages must be 1-20 {role, content} items ending with a user message' });
  }

  try {
    const scan = await prisma.scan.findUnique({
      where: { id: String(req.params.scanId) },
      include: {
        vulnerabilities: {
          orderBy: { riskScore: { sort: 'desc', nulls: 'last' } },
          // Only what the prompt needs: descriptions would make 1000+ CVEs heavy on a 1 GB server.
          select: {
            vulnerabilityId: true, pkgName: true, installedVersion: true, fixedVersion: true, severity: true,
            title: true, riskScore: true, riskReasons: true, attackType: true,
          },
        },
      },
    });
    if (!scan) return res.status(404).json({ message: 'scan not found' });
    if (scan.userId !== req.user!.id) return res.status(403).json({ message: 'forbidden' });
    if (scan.status !== 'DONE') return res.status(409).json({ message: 'scan is not finished yet' });

    const reply = await askAssistant(scan.image, scan.vulnerabilities, messages as ChatMessage[]);
    return res.status(200).json({ reply });
  } catch (err) {
    console.error('assistant failed:', err);
    return res.status(502).json({ message: 'the assistant is unavailable right now' });
  }
});

// List the authenticated user's scans.
scanRouter.get('/', async (req: Request, res: Response) => {
  try {
    const scans = await prisma.scan.findMany({
      where: { userId: req.user!.id },
      orderBy: { createdAt: 'desc' },
      take: 50,
    });
    return res.status(200).json(scans);
  } catch {
    return res.status(500).json({ message: 'failed to list scans' });
  }
});

export default scanRouter;
