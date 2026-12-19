import math
import sys
from collections import Counter

import pandas as pd
import tldextract


def shannon_entropy(text: str) -> float:
    """Calculate the Shannon entropy of a string."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def split_domain(query: str) -> tuple[str, str]:
    """Split a DNS query into (base_domain, subdomain)."""
    query = str(query).strip().lower().rstrip(".")
    ext = tldextract.extract(query)
    if ext.suffix:
        base_domain = f"{ext.domain}.{ext.suffix}"
        subdomain = ext.subdomain
    else:
        # Handle local lab domains without a public suffix (e.g., *.tunnel.lab)
        parts = query.split(".")
        if len(parts) >= 2:
            base_domain = ".".join(parts[-2:])
            subdomain = ".".join(parts[:-2])
        else:
            base_domain = query
            subdomain = ""
    return base_domain, subdomain


def load_zeek_dns_log(filepath: str) -> pd.DataFrame:
    """Load a standard Zeek TSV dns.log file into a DataFrame."""
    fields = None
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            if line.startswith("#fields"):
                fields = line.strip().split("\t")[1:]
                break
    if not fields:
        raise ValueError("Missing '#fields' header in dns.log")

    df = pd.read_csv(
        filepath,
        sep="\t",
        comment="#",
        names=fields,
        na_values=["-", "(empty)"],
        low_memory=False,
    )
    return df


def analyze_dns_log(
    filepath: str,
    entropy_threshold: float = 3.5,
    label_len_threshold: int = 30,
    unique_sub_threshold: int = 50,
) -> None:
    df = load_zeek_dns_log(filepath)
    df = df.dropna(subset=["query"]).copy()

    # Split query into base domain and subdomain
    split_res = df["query"].apply(split_domain)
    df["base_domain"] = [x[0] for x in split_res]
    df["subdomain"] = [x[1] for x in split_res]

    # Feature 1: Shannon entropy of the subdomain
    df["entropy"] = df["subdomain"].apply(shannon_entropy)

    # Feature 2: Maximum label length (part between dots) in the subdomain
    df["max_label_len"] = df["subdomain"].apply(
        lambda s: max((len(lbl) for lbl in s.split(".")), default=0) if s else 0
    )

    # Feature 3: Number of unique subdomains per base domain
    df["unique_subdomains"] = df.groupby("base_domain")["subdomain"].transform("nunique")

    # Detection flag based on heuristic thresholds
    df["is_tunnel"] = (
            ((df["entropy"] > entropy_threshold) & (df["subdomain"].str.len() > 20))
            | (df["max_label_len"] > label_len_threshold)
            | (df["unique_subdomains"] > unique_sub_threshold)
        )

    total = len(df)
    flagged = len(df[df["is_tunnel"]])
    rate = (flagged / total * 100) if total > 0 else 0.0

    print(f"File: {filepath}")
    print(f"Total DNS queries: {total}")
    print(f"Flagged as tunnel: {flagged} ({rate:.2f}%)")

    tunnel_df: pd.DataFrame = df.loc[df["is_tunnel"]]
    suspicious_domains: pd.DataFrame = (
        tunnel_df.groupby("base_domain")
        .agg(
            queries=("query", "count"),
            unique_subs=("subdomain", "nunique"),
            avg_entropy=("entropy", "mean"),
            max_label=("max_label_len", "max"),
        )
        .sort_values(by=["queries"], ascending=False)
    )
    print("\nTop suspicious domains:")
    print(suspicious_domains.head(10) if not suspicious_domains.empty else "None detected")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python scripts/zeek_detector.py <path_to_dns.log>")
        sys.exit(1)
    analyze_dns_log(sys.argv[1])
