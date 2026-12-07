"""Fake Ollama server for testing the LLM path without a GPU.

    python tests/mock_ollama.py 11435      # then point the app's Ollama host at http://localhost:11435

It answers in Ollama's JSON-mode format and deliberately misbehaves so the critic can be seen
working: the first hypothesis cites a finding that does not exist (F-999) and its narrative names an
IP address and a file path that appear nowhere in the evidence.
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, obj):
        b = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        self._send({"models": [{"name": "qwen2.5:7b"}]})

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        system, user = req["messages"][0]["content"], req["messages"][1]["content"]
        if "Hypothesis agent" in system:
            data = json.loads(user)
            ids = [f["id"] for f in data["findings"]]
            out = {"hypotheses": [
                {"title": "Web server exploitation leading to an implant",
                 "narrative": "The web server was exploited, dropped an implant that beaconed to 203.0.113.77 and "
                              "staged tooling in /tmp/.hidden_tool before hiding a payload.",
                 "attack_path": ids, "stages": data["observed_stage_sequence"], "supporting_findings": ids + ["F-999"],
                 "contradicting_findings": [], "gaps": ["No exfiltration observed"], "confidence": 0.85},
                {"title": "Routine software update",
                 "narrative": "A package update downloaded and ran a helper binary.",
                 "attack_path": ids[1:3], "stages": ["Command and Control"], "supporting_findings": ids[1:3],
                 "contradicting_findings": ids[:1], "gaps": ["Package manager logs"], "confidence": 0.4}]}
        elif "Critic agent" in system:
            out = {"critiques": [{"title": h["title"], "critique": f"Mock critique for {h['title']}.",
                                  "next_evidence": ["Memory image of the implant process"]} for h in json.loads(user)]}
        else:
            out = {"summary": "Mock executive summary."}
        self._send({"message": {"role": "assistant", "content": json.dumps(out)}})


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 11434), H).serve_forever()
