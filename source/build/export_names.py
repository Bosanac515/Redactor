"""Turns spaCy's en_core_web_md name finder into models/names.npz, which names.py runs with numpy alone.
Only needed to rebuild that file. Run: pip install spacy en_core_web_md srsly, then python export_names.py"""
import json
from pathlib import Path

import numpy as np
import spacy
import srsly
from spacy.attrs import NORM, ORTH
from spacy.lang.norm_exceptions import BASE_NORMS
from spacy.symbols import IDS

nlp = spacy.load("en_core_web_md", disable=["tok2vec", "tagger", "parser", "senter", "attribute_ruler", "lemmatizer"])
ner, home = nlp.get_pipe("ner"), Path(nlp.path)
out, hashes, blocks, linears = {}, [], [], []
for layer in ner.model.walk():
    if layer.name == "hashembed":
        hashes.append(layer.get_param("E"))
        assert layer.attrs["seed"] == 7 + len(hashes)
    elif layer.name == "static_vectors":
        W = layer.get_param("W")
    elif layer.name == "maxout":
        blocks.append([layer.get_param("W"), layer.get_param("b")])
    elif layer.name == "layernorm":
        blocks[-1] += [layer.get_param("G"), layer.get_param("b")]
    elif layer.name == "linear":
        linears.append((layer.get_param("W"), layer.get_param("b")))
    elif layer.name == "precomputable_affine":
        for name in ("W", "b", "pad"):
            out["state_" + name] = layer.get_param(name)
assert len(hashes) == 4 and len(blocks) == 5 and len(linears) == 2
for i, table in enumerate(hashes):
    out[f"hash{i}"] = table.astype(np.float16)
for i, block in enumerate(blocks):
    for name, value in zip(("W", "b", "G", "shift"), block):
        out[f"block{i}_{name}"] = value
(out["up_W"], out["up_b"]), (out["down_W"], out["down_b"]) = sorted(linears, key=lambda l: l[0].shape[1])  # 64 wide, then 96
# Word vectors are only ever used after this projection, so store the result: 20000 x 96 instead of x 300.
out["vectors"] = (nlp.vocab.vectors.data @ W.T).astype(np.float16)
rows = srsly.msgpack_loads((home / "vocab" / "key2row").read_bytes())
keys = np.array(sorted(rows), dtype=np.uint64)
out["vector_keys"], out["vector_rows"] = keys, np.array([rows[int(k)] for k in keys], dtype=np.uint16)

t = srsly.msgpack_loads((home / "tokenizer").read_bytes())
assert t["token_match"] is None and t["faster_heuristics"]
exceptions = {k: [[a[ORTH], a.get(NORM)] for a in v] for k, v in t["exceptions"].items()}
norms = {str(nlp.vocab.strings.add(k)): v for k, v in BASE_NORMS.items()}  # keyed by word number
norms.update({str(k): v for k, v in nlp.vocab.lookups.get_table("lexeme_norm").items()})
moves = [ner.moves.get_class_name(i) for i in range(ner.moves.n_moves)]
text = {"prefix": t["prefix_search"], "suffix": t["suffix_search"], "infix": t["infix_finditer"], "url": t["url_match"],
        "exceptions": exceptions, "norms": norms, "moves": moves, "symbols": {k: v for k, v in IDS.items() if v}}
out["text"] = np.frombuffer(json.dumps(text).encode(), dtype=np.uint8)
target = Path(__file__).parent.parent / "models" / "names.npz"
np.savez_compressed(target, **out)
print(target, target.stat().st_size)
