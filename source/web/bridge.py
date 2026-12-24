"""Runs ../core.py inside the page, one step at a time, so worker.js can do the parts Python can't."""
import json

import numpy as np
from pyodide.ffi import to_js

import core

app = core.App()


class Job:
    def __init__(self, action, body, data=None):
        if action == "add":
            self.steps = iter(())
            self.answer = app.add(body["name"], data)
        else:
            self.steps = core.handle(app, action, body)
            self.answer = None
        self.reply = self.error = None

    def step(self):
        """("run", network, shape, numbers), ("decode", bytes), ("at", json) or ("done", json)."""
        if self.answer is not None:
            return to_js(["done", json.dumps(self.answer)])
        reply, error, self.reply, self.error = self.reply, self.error, None, None
        try:
            step = self.steps.throw(ValueError("failed")) if error else self.steps.send(reply)
        except StopIteration as end:
            return to_js(["done", json.dumps(end.value)])
        if step[0] == "run":
            array = np.ascontiguousarray(step[2], np.float32)
            return to_js(["run", step[1], list(array.shape), array.ravel()])
        if step[0] == "decode":
            return to_js(["decode", step[1]])
        return to_js(["at", json.dumps([round(step[1], 4), step[2] if len(step) > 2 else None])])

    def outputs(self, parts):
        """Answers of a network: a flat list of numbers, shape, numbers, shape..."""
        parts = parts.to_py()
        self.reply = [np.asarray(parts[i]).reshape(parts[i + 1]) for i in range(0, len(parts), 2)]

    def picture(self, pixels, width, height):
        self.reply = np.frombuffer(pixels.to_py(), np.uint8).reshape(height, width, 4)[:, :, :3].copy()

    def failed(self):
        self.error = True


def start(action, body, data):
    return Job(action, json.loads(body), data.to_bytes() if data else None)
