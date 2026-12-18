import json
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, confusion_matrix
from sklearn.model_selection import train_test_split


def main() -> None:
    model_dir = Path(__file__).resolve().parent
    data_path = model_dir / "data.csv"
    model_path = model_dir / "kavach_model.joblib"
    permissions_path = model_dir / "permissions.json"

    df = pd.read_csv(data_path)
    if "Result" not in df.columns:
        raise ValueError("Expected target column 'Result' in data.csv")

    permission_columns = [col for col in df.columns if col != "Result"]
    X = df[permission_columns]
    y = df["Result"]

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.2,
        stratify=y,
        random_state=42,
    )

    clf = RandomForestClassifier(
        n_estimators=300,
        random_state=42,
        n_jobs=-1,
    )
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    acc = accuracy_score(y_test, y_pred)

    # Confusion matrix with labels [0, 1]:
    # [[tn, fp],
    #  [fn, tp]]
    tn, fp, fn, tp = confusion_matrix(y_test, y_pred, labels=[0, 1]).ravel()
    total_malware_test = int((y_test == 1).sum())
    total_benign_test = int((y_test == 0).sum())

    joblib.dump(clf, model_path)
    with open(permissions_path, "w", encoding="utf-8") as f:
        json.dump(permission_columns, f, indent=2)

    print(f"Dataset shape: {df.shape[0]} rows, {len(permission_columns)} permission columns")
    print(f"Train size: {len(X_train)}, Test size: {len(X_test)}")
    print(f"Accuracy: {acc * 100:.2f}%")
    print(f"Missed malware (false negatives): {fn} of {total_malware_test}")
    print(f"Wrongly flagged safe apps (false positives): {fp} of {total_benign_test}")
    print(f"Saved model to: {model_path}")
    print(f"Saved {len(permission_columns)} permissions to: {permissions_path}")


if __name__ == "__main__":
    main()
