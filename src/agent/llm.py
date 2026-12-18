"""Run an open model on this machine with llama.cpp and connect it to the harness."""
import http.client
import json
import socket
import subprocess
import time

from config import LLM_HOME, ROOT, load_model_config

from .harness import LLMReply


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class LocalLLM:
    """A llama-server process that only this machine can reach. Use it as a context manager."""

    def __init__(self, name=None):
        config = load_model_config()
        self.name = name or config["selected"]
        self.model, self.settings = config["models"][self.name], config["generation"]
        folder = LLM_HOME / f"llama.cpp-{config['runtime']['version']}"
        self.server = next(iter(folder.rglob("llama-server.exe")), None) or next(iter(folder.rglob("llama-server")), None)
        self.weights = LLM_HOME / self.model["file"]
        if not self.server or not self.weights.exists():
            raise FileNotFoundError(f"{self.name} is not in {LLM_HOME}; run python src/fetch_models.py")
        self.calls = []  # timing of every request, for measurements
        self.load_s = None

    def __enter__(self):
        self.port = free_port()
        log = ROOT / "logs"
        log.mkdir(exist_ok=True)
        self.log = open(log / f"llama-server-{self.name}.log", "w", encoding="utf-8")
        command = [str(self.server), "-m", str(self.weights), "--host", "127.0.0.1", "--port", str(self.port),
                   "-c", str(self.settings["context_tokens"]), "-np", "1", "-t", str(self.settings["threads"]),
                   "-dev", self.settings["device"], "--jinja", "--no-webui"]
        begun = time.monotonic()
        self.process = subprocess.Popen(command, stdout=self.log, stderr=subprocess.STDOUT)
        while time.monotonic() - begun < 180:
            if self.process.poll() is not None:
                break
            try:
                if self._request("GET", "/health", None, 2)[0] == 200:
                    self.load_s = round(time.monotonic() - begun, 1)
                    return self
            except OSError:
                pass
            time.sleep(0.3)
        self.__exit__()
        raise RuntimeError(f"llama-server did not start; see {self.log.name}")

    def __exit__(self, *_):
        self.process.terminate()
        self.process.wait(20)
        self.log.close()

    def _request(self, method, path, body, timeout_s):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout_s)
        try:
            connection.request(method, path, json.dumps(body) if body else None, {"Content-Type": "application/json"})
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def complete(self, messages, schema, max_tokens, timeout_s):
        """One reply. The schema is turned into a grammar, so the reply can only be valid JSON of that shape."""
        body = {"messages": messages, "max_tokens": max_tokens, "cache_prompt": True,
                "temperature": self.settings["temperature"], "seed": self.settings["seed"],
                "chat_template_kwargs": {"enable_thinking": self.settings["thinking"]},
                "response_format": {"type": "json_schema", "json_schema": {"name": "action", "schema": schema}}}
        begun = time.monotonic()
        status, raw = self._request("POST", "/v1/chat/completions", body, timeout_s)
        if status != 200:
            raise RuntimeError(f"HTTP {status}: {raw[:300].decode('utf-8', 'replace')}")
        reply = json.loads(raw)
        usage, timing = reply["usage"], reply.get("timings", {})
        self.calls.append({"seconds": round(time.monotonic() - begun, 2), "prompt_tokens": usage["prompt_tokens"],
                           "new_prompt_tokens": timing.get("prompt_n"), "completion_tokens": usage["completion_tokens"],
                           "prompt_per_s": timing.get("prompt_per_second"), "reply_per_s": timing.get("predicted_per_second")})
        new = timing.get("prompt_n")
        return LLMReply(reply["choices"][0]["message"]["content"], usage["prompt_tokens"], usage["completion_tokens"],
                        usage["prompt_tokens"] - new if new is not None else None)

    def describe(self):
        """What a trace needs to name the model run. The hash is the one fetch_models.py checked at download."""
        config = load_model_config()
        return {"llm": self.name, "model": self.model, "runtime": config["runtime"], "generation": self.settings,
                "server": "llama-server on 127.0.0.1 (local only)", "weights_file": str(self.weights.name),
                "weights_bytes": self.weights.stat().st_size}
