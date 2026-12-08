"""
Peer groups: users clustered on which hosts they access (brief: "clustering", "user baselines").

Each user's training successes form a binary user x host vector. Vectors are
TF-IDF weighted (hosts every user touches carry little information) and
L2-normalised, then clustered with seeded k-means. Users absent from training
have no group (peer features are NaN for them).

Deterministic: users and hosts are sorted before building the matrix and the
k-means seed is fixed. Memory is the sparse matrix (one entry per training
user-host pair).
"""

from __future__ import annotations

from typing import Dict, Mapping, Set

import numpy as np
from scipy import sparse
from sklearn.cluster import MiniBatchKMeans
from sklearn.feature_extraction.text import TfidfTransformer


def fit_peer_groups(user_hosts: Mapping[str, Set[str]], n_clusters: int, random_state: int) -> Dict[str, int]:
    users = sorted(u for u, hosts in user_hosts.items() if hosts)
    if n_clusters <= 0 or not users:
        return {}
    k = min(n_clusters, len(users))
    if k == 1:
        return {u: 0 for u in users}
    hosts = sorted({h for u in users for h in user_hosts[u]})
    column = {h: j for j, h in enumerate(hosts)}
    rows, cols = [], []
    for i, u in enumerate(users):
        for h in user_hosts[u]:
            rows.append(i)
            cols.append(column[h])
    matrix = sparse.csr_matrix((np.ones(len(rows)), (rows, cols)), shape=(len(users), len(hosts)))
    weighted = TfidfTransformer(norm="l2", sublinear_tf=True).fit_transform(matrix)
    model = MiniBatchKMeans(n_clusters=k, random_state=random_state, n_init=3, batch_size=4096)
    labels = model.fit_predict(weighted)
    return {u: int(g) for u, g in zip(users, labels)}


def group_sizes(groups: Mapping[str, int]) -> Dict[int, int]:
    sizes: Dict[int, int] = {}
    for g in groups.values():
        sizes[g] = sizes.get(g, 0) + 1
    return sizes
