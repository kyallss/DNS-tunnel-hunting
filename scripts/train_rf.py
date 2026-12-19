import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, recall_score
from sklearn.model_selection import train_test_split

# upploading of 5 files
files = [
    ("data/benign-chrome.csv", 0, "benign-chrome"),
    ("data/benign-firefox.csv", 0, "benign-firefox"),
    ("data/mal-dnscat2.csv", 1, "dnscat2"),
    ("data/mal-iodine.csv", 1, "iodine"),
    ("data/mal-dns2tcp.csv", 1, "dns2tcp"),
]

dfs = []
for path, label, tool in files:
    temp_df = pd.read_csv(path)
    temp_df = pd.read_csv(path)
    temp_df["TargetLabel"] = label
    temp_df["Tool"] = tool
    dfs.append(temp_df)

df = pd.concat(dfs, ignore_index=True)

if "DoH" in df.columns:
    df = df[df["DoH"].astype(str).str.lower().isin(["true", "1"])]

#deleting id and old labels (if present)
drop_cols = ["SourceIP", "DestinationIP", "SourcePort", "DestinationPort", "TimeStamp", "Label", "DoH"]
df = df.drop(columns=[c for c in drop_cols if c in df.columns])

# cleaning infinites (inf) and NaN values
df = df.replace([np.inf, -np.inf], np.nan).dropna()

# dividing into features X, target variavle y, name of tool
X = df.drop(columns=["TargetLabel", "Tool"])
y = df["TargetLabel"]
tools = df["Tool"]

X_train, X_test, y_train, y_test, tools_train, tools_test = train_test_split(
    X, y, tools, test_size=0.2, random_state=42, stratify=tools
)

# training random forest
rf = RandomForestClassifier(
    n_estimators=100,
    max_depth=20,
    random_state=42,
    n_jobs=-1
)
rf.fit(X_train, y_train)

# overall evaluation on test
y_pred = rf.predict(X_test)
print("Confusion Matrix:\n", confusion_matrix(y_test, y_pred))
print("\nClassification Report:\n", classification_report(y_test, y_pred, digits=4))

# recall for each tunneling tool
print("Tools' Recall:")
for tool_name in ["dnscat2", "iodine", "dns2tcp"]:
    mask = (tools_test == tool_name)
    tool_recall = recall_score(y_test[mask], y_pred[mask])
    print(f"  {tool_name}: {tool_recall:.4f}")

importances = pd.Series(rf.feature_importances_, index=X.columns).sort_values(ascending=False)
print("\nTop 5 Features:\n", importances.head(5))

joblib.dump(rf, "data/rf_dns_tunnel_model.joblib")
print("\nModel saved to data/rf_dns_tunnel_model.joblib")
