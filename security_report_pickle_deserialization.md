# Security Report: Unsafe Pickle/Joblib Deserialization in scikit-learn Dataset Loaders

**Date**: 2026-04-01
**Severity**: HIGH / CRITICAL (CWE-502: Deserialization of Untrusted Data)
**Affected Component**: `sklearn.datasets` — all `fetch_*` functions with local caching
**Impact**: Arbitrary Code Execution (RCE)

---

## Executive Summary

All seven `fetch_*` dataset loader functions in scikit-learn deserialize cached data
from disk using `pickle.loads()` or `joblib.load()` **without any integrity verification**.
An attacker who can influence the cache directory — via the `data_home` parameter or
the `SCIKIT_LEARN_DATA` environment variable — can plant a crafted malicious pickle
file that executes arbitrary Python code when the cache is loaded.

The downstream `_fetch_remote()` helper **does** verify SHA-256 checksums on
freshly downloaded files, but this check is bypassed entirely when a cache file
already exists on disk.

---

## Root Cause

### Entry Point: `get_data_home()` (`sklearn/datasets/_base.py:48-86`)

```python
def get_data_home(data_home=None) -> str:
    if data_home is None:
        data_home = environ.get("SCIKIT_LEARN_DATA", join("~", "scikit_learn_data"))
    data_home = expanduser(data_home)
    makedirs(data_home, exist_ok=True)
    return data_home
```

- Accepts arbitrary filesystem paths from user parameter or environment variable.
- No validation, no allowlist, no integrity check on contents.
- Every `fetch_*` function routes through this.

### Missing Control: No Integrity Check Before Deserialization

`_fetch_remote()` (`sklearn/datasets/_base.py:1434`) verifies SHA-256 **only** on
download. Once a file is cached to disk, subsequent loads via `pickle.loads()` or
`joblib.load()` trust it unconditionally.

---

## Confirmed Vulnerability Chains

### Chain 1: `fetch_20newsgroups` → `pickle.loads()`

- **File**: `sklearn/datasets/_twenty_newsgroups.py`
- **Sink**: Line 310 — `pickle.loads(uncompressed_content)`
- **Flow**:
  ```
  data_home (user input, line 179)
    → get_data_home()                          [_base.py:48]
    → cache_path = _pkl_filepath(data_home, CACHE_NAME)  [line 302]
    → open(cache_path, "rb").read()            [line 307-308]
    → codecs.decode(..., "zlib_codec")         [line 309]
    → pickle.loads(uncompressed_content)       [line 310] ← RCE
  ```
- **Malicious file**: `{data_home}/20news-bydate_py3.pkl` (zlib-compressed pickle)

### Chain 2: `fetch_species_distributions` → `joblib.load()`

- **File**: `sklearn/datasets/_species_distributions.py`
- **Sink**: Line 285 — `joblib.load(archive_path)`
- **Flow**:
  ```
  data_home (user input, line 141)
    → get_data_home()
    → archive_path = _pkl_filepath(data_home, DATA_ARCHIVE_NAME)  [line 249]
    → exists(archive_path) == True             [line 251]
    → joblib.load(archive_path)               [line 285] ← RCE
  ```
- **Malicious file**: `{data_home}/species_coverage_py3.pkl`

### Chain 3: `fetch_rcv1` → `joblib.load()` x4

- **File**: `sklearn/datasets/_rcv1.py`
- **Sinks**: Lines 238, 239, 294, 295
- **Flow**:
  ```
  data_home (user input, line 139)
    → get_data_home()
    → rcv1_dir = join(data_home, "RCV1")
    → samples_path     = _pkl_filepath(rcv1_dir, "samples")
    → sample_id_path   = _pkl_filepath(rcv1_dir, "sample_id")
    → sample_topics_path = _pkl_filepath(rcv1_dir, "sample_topics")
    → topics_path      = _pkl_filepath(rcv1_dir, "topics")
    → joblib.load(samples_path)               [line 238] ← RCE
    → joblib.load(sample_id_path)             [line 239] ← RCE
    → joblib.load(sample_topics_path)         [line 294] ← RCE
    → joblib.load(topics_path)                [line 295] ← RCE
  ```
- **Malicious file**: any of `{data_home}/RCV1/{samples,sample_id,sample_topics,topics}_py3.pkl`

### Chain 4: `fetch_olivetti_faces` → `joblib.load()`

- **File**: `sklearn/datasets/_olivetti_faces.py`
- **Sink**: Line 165 — `joblib.load(filepath)`
- **Flow**:
  ```
  data_home (user input, line 56)
    → get_data_home()                          [line 147]
    → filepath = _pkl_filepath(data_home, "olivetti.pkz")  [line 148]
    → exists(filepath) == True                 [line 149]
    → joblib.load(filepath)                   [line 165] ← RCE
  ```
- **Malicious file**: `{data_home}/olivetti_py3.pkz`

### Chain 5: `fetch_covtype` → `joblib.load()` x2

- **File**: `sklearn/datasets/_covtype.py`
- **Sinks**: Lines 221, 222
- **Flow**:
  ```
  data_home (user input, line 89)
    → get_data_home()                          [line 186]
    → covtype_dir = join(data_home, "covertype")
    → samples_path = _pkl_filepath(covtype_dir, "samples")  [line 188]
    → targets_path = _pkl_filepath(covtype_dir, "targets")  [line 189]
    → joblib.load(samples_path)               [line 221] ← RCE
    → joblib.load(targets_path)               [line 222] ← RCE
  ```
- **Malicious file**: `{data_home}/covertype/{samples,targets}_py3.pkl`

### Chain 6: `fetch_kddcup99` → `joblib.load()` x2

- **File**: `sklearn/datasets/_kddcup99.py`
- **Sinks**: Lines 374, 375
- **Flow**:
  ```
  data_home (user input, line 87)
    → get_data_home()
    → kddcup_dir = join(data_home, "kddcup99_10")
    → samples_path = _pkl_filepath(kddcup_dir, "samples")
    → targets_path = _pkl_filepath(kddcup_dir, "targets")
    → available = exists(samples_path) and exists(targets_path)
    → joblib.load(samples_path)               [line 374] ← RCE
    → joblib.load(targets_path)               [line 375] ← RCE
  ```
- **Malicious file**: `{data_home}/kddcup99_10/{samples,targets}_py3.pkl`

### Chain 7: `fetch_california_housing` → `joblib.load()`

- **File**: `sklearn/datasets/_california_housing.py`
- **Sink**: Line 195 — `joblib.load(filepath)`
- **Flow**:
  ```
  data_home (user input, line 85)
    → get_data_home()                          [line 164]
    → filepath = _pkl_filepath(data_home, "cal_housing.pkz")  [line 166]
    → exists(filepath) == True                 [line 167]
    → joblib.load(filepath)                   [line 195] ← RCE
  ```
- **Malicious file**: `{data_home}/cal_housing_py3.pkz`

---

## Attack Scenarios

### Scenario A: Malicious `data_home` Parameter
An attacker who controls the `data_home` argument (e.g., in a shared notebook,
a web application accepting user parameters, or a library wrapping scikit-learn)
can point it at a directory containing pre-crafted malicious pickle files.

### Scenario B: Environment Variable Poisoning
If `SCIKIT_LEARN_DATA` is set to an attacker-controlled path (e.g., via a
compromised `.bashrc`, CI config, or container entrypoint), all `fetch_*` calls
that use the default `data_home=None` will load from the attacker's directory.

### Scenario C: Cache Poisoning on Shared Filesystem
On shared systems (HPC clusters, shared home directories, multi-user Jupyter
hubs), an attacker with write access to another user's `~/scikit_learn_data`
can replace cached `.pkl` files with malicious payloads.

---

## Totals

| Metric | Count |
|--------|-------|
| Affected functions | 7 |
| Deserialization sinks | 13 (1 pickle.loads + 12 joblib.load) |
| Input vectors | 2 (parameter + env var) |
| Integrity checks before deser | 0 |

---

## Recommendations

1. **Add checksum verification** for cached files before `pickle.loads()` / `joblib.load()`.
   Store expected SHA-256 alongside the cached file and verify before loading.

2. **Migrate away from pickle** for cache format. Use safer formats like `.npz`
   (NumPy) or CSV/Parquet where possible.

3. **Restrict `data_home`** paths — resolve symlinks, reject paths outside
   expected directories, validate ownership and permissions.

4. **Document the risk** clearly in docstrings: "Do not point `data_home` at
   untrusted directories — cached files are deserialized without verification."

5. **Consider `hmac` signing** for cached files: sign with a per-installation
   secret on write, verify on read.
