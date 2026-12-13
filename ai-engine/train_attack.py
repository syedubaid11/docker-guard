"""Train the attack-type classifier: a TF-IDF baseline vs fine-tuned DistilBERT, on the same test CVEs.

Run:         python train_attack.py
Smoke test:  PER_CLASS=20 TEST_N=200 python train_attack.py
Writes to ./results: attack_metrics.csv, attack_report.txt, attack_confusion.png;
and to ./models: attack_baseline.joblib, attack_bert/
"""
import os
import time

import joblib
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
import torch
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import ConfusionMatrixDisplay, accuracy_score, classification_report, f1_score
from sklearn.pipeline import make_pipeline
from torch.utils.data import DataLoader, TensorDataset
from transformers import AutoModelForSequenceClassification, AutoTokenizer, get_linear_schedule_with_warmup

import train
from attack_types import LABELS, label_from_cwes

MODELS, RESULTS = train.MODELS, train.RESULTS
BERT = "distilbert-base-uncased"
PER_CLASS = int(os.environ.get("PER_CLASS", 2000))
TEST_N = int(os.environ.get("TEST_N", 4000))
MAX_TOKENS, BATCH, EPOCHS, LR = 128, 16, 1, 5e-5


def load_split():
    df = pd.DataFrame([r for y in train.YEARS for r in train.load_year(y)])
    df["label"] = df["cwes"].map(label_from_cwes)
    df = df.dropna(subset=["label"])
    df = df[df["description"] != ""].sort_values("published")
    cut = int(len(df) * 0.8)  # oldest 80% to train, newest 20% to test
    return df.iloc[:cut], df.iloc[cut:]


def baseline():
    return make_pipeline(
        TfidfVectorizer(max_features=50000, ngram_range=(1, 2), stop_words="english", min_df=3, sublinear_tf=True),
        LogisticRegression(max_iter=2000, class_weight="balanced"),
    )


def scores(name, truth, pred):
    return {
        "model": name,
        "accuracy": accuracy_score(truth, pred),
        "macro_f1": f1_score(truth, pred, average="macro"),
        "weighted_f1": f1_score(truth, pred, average="weighted"),
    }


def fine_tune(texts, labels):
    tok = AutoTokenizer.from_pretrained(BERT)
    model = AutoModelForSequenceClassification.from_pretrained(
        BERT, num_labels=len(LABELS), id2label=dict(enumerate(LABELS)), label2id={l: i for i, l in enumerate(LABELS)}
    )
    enc = tok(list(texts), truncation=True, max_length=MAX_TOKENS, padding="max_length", return_tensors="pt")
    y = torch.tensor([LABELS.index(l) for l in labels])
    loader = DataLoader(TensorDataset(enc["input_ids"], enc["attention_mask"], y), batch_size=BATCH, shuffle=True)

    steps = len(loader) * EPOCHS
    optimizer = torch.optim.AdamW(model.parameters(), lr=LR)
    schedule = get_linear_schedule_with_warmup(optimizer, steps // 10, steps)
    model.train()
    start = time.time()
    for epoch in range(EPOCHS):
        for step, (ids, mask, target) in enumerate(loader, 1):
            loss = model(input_ids=ids, attention_mask=mask, labels=target).loss
            loss.backward()
            optimizer.step()
            schedule.step()
            optimizer.zero_grad()
            if step % 50 == 0 or step == len(loader):
                print(f"  epoch {epoch + 1} step {step}/{len(loader)} loss {loss.item():.3f} "
                      f"({time.time() - start:.0f}s)", flush=True)
    return tok, model


@torch.no_grad()
def bert_predict(tok, model, texts):
    model.eval()
    preds = []
    for i in range(0, len(texts), 64):
        enc = tok(texts[i:i + 64], truncation=True, max_length=MAX_TOKENS, padding=True, return_tensors="pt")
        preds += [LABELS[j] for j in model(**enc).logits.argmax(-1).tolist()]
    return preds


def main():
    torch.manual_seed(0)
    MODELS.mkdir(exist_ok=True)
    RESULTS.mkdir(exist_ok=True)
    train_df, test_df = load_split()
    test_df = test_df.sample(min(TEST_N, len(test_df)), random_state=0)
    sample = train_df.groupby("label").sample(PER_CLASS, random_state=0)  # same count per attack type
    truth, texts = test_df["label"], test_df["description"]
    print(f"train: {len(train_df)} | DistilBERT sample: {len(sample)} | test: {len(test_df)}")

    print("training baselines")
    full = baseline().fit(train_df["description"], train_df["label"])
    small = baseline().fit(sample["description"], sample["label"])

    print(f"fine-tuning {BERT} on {len(sample)} CVEs")
    tok, model = fine_tune(sample["description"], sample["label"])
    bert = bert_predict(tok, model, texts.tolist())

    preds = {
        "TF-IDF + LogReg (all train data)": full.predict(texts),
        "TF-IDF + LogReg (same sample as BERT)": small.predict(texts),
        "DistilBERT (fine-tuned)": bert,
    }
    table = pd.DataFrame([scores(name, truth, pred) for name, pred in preds.items()]).round(4)
    table.to_csv(RESULTS / "attack_metrics.csv", index=False)
    print(table.to_string(index=False))

    report = "\n\n".join(
        f"== {name} ==\n{classification_report(truth, pred, digits=3, zero_division=0)}" for name, pred in preds.items()
    )
    (RESULTS / "attack_report.txt").write_text(report, encoding="utf-8")

    ConfusionMatrixDisplay.from_predictions(
        truth, bert, labels=LABELS, normalize="true", values_format=".2f", xticks_rotation=45, cmap="Blues"
    )
    plt.title("DistilBERT attack-type confusion (rows = true type)")
    plt.gcf().set_size_inches(10, 8)
    plt.savefig(RESULTS / "attack_confusion.png", dpi=150, bbox_inches="tight")

    joblib.dump(full, MODELS / "attack_baseline.joblib")
    model.save_pretrained(MODELS / "attack_bert")
    tok.save_pretrained(MODELS / "attack_bert")
    print("saved models to", MODELS)


if __name__ == "__main__":
    main()
