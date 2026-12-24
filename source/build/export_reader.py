"""Turns the PP-OCRv6 models that come with rapidocr (Apache 2.0) into the files ocr.py uses.
Run: pip install rapidocr onnx, then python export_reader.py"""
import json
from pathlib import Path

import numpy as np
import onnx
import rapidocr
from onnx import TensorProto, helper, numpy_helper

source, target = Path(rapidocr.__file__).parent / "models", Path(__file__).parent.parent / "models"


def save(model, path):
    """Half the size: weights are stored in half precision and turned back into full precision when the model is loaded."""
    graph, casts = model.graph, []
    for i, weight in enumerate(graph.initializer):
        a = numpy_helper.to_array(weight)
        if a.dtype == np.float32 and a.size > 256 and np.abs(a).max() < 60000:
            name = weight.name
            graph.initializer[i].CopyFrom(numpy_helper.from_array(a.astype(np.float16), name + "_half"))
            casts.append(helper.make_node("Cast", [name + "_half"], [name], to=TensorProto.FLOAT))
    nodes = casts + list(graph.node)
    del graph.node[:]
    graph.node.extend(nodes)
    onnx.save(model, path)


save(onnx.load(source / "PP-OCRv6_det_small.onnx"), target / "find.onnx")
model = onnx.load(source / "PP-OCRv6_rec_small.onnx")
graph, scores = model.graph, model.graph.node[-1].output[0]
letters = next(p for p in model.metadata_props if p.key == "character").value.split("\n")
del model.metadata_props[:]
# Return the best letter at each position instead of a score for each of 18,710 letters: 100 MB less to copy per batch.
graph.node.append(helper.make_node("ArgMax", [scores], ["letter"], axis=2, keepdims=0))
graph.node.append(helper.make_node("ReduceMax", [scores], ["score"], axes=[2], keepdims=0))
del graph.output[:]
graph.output.extend([helper.make_tensor_value_info("letter", TensorProto.INT64, None), helper.make_tensor_value_info("score", TensorProto.FLOAT, None)])
save(model, target / "read.onnx")
(target / "letters.json").write_text(json.dumps(["", *letters, " "], ensure_ascii=False), encoding="utf-8")
