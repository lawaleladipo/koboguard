"""Small HTTP server that turns a voice note into text with Tok234 (sherpa-onnx, 8-bit edition).

Model: https://huggingface.co/Ray-Tala/Tok234  (CC BY-NC-SA 4.0, non-commercial; see README.md)

    python server.py --model-dir ./tok234-int8 [--port 8765] [--token SECRET] [--threads 4]

    GET  /health      -> {"ok": true}
    POST /transcribe  -> body: audio bytes (WAV, OGG/Opus, FLAC; WebM/MP4/MP3 need ffmpeg on PATH)
                         reply: {"text": "...", "language": "yo", "duration_s": 12.3}

It binds to 127.0.0.1 by default. If you expose it, set --token and send "Authorization: Bearer ...".
Follows the model card: 16 kHz mono input, pieces of at most 20 s cut at pauses, beam search (4 paths),
language tag removed (kept as "language"), digit stand-ins for 6 and 8 mapped back.
"""
import argparse
import hmac
import io
import json
import re
import shutil
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import numpy as np
import sherpa_onnx
import soundfile as sf

SAMPLE_RATE = 16000
MAX_SECONDS = 60
MAX_BODY_BYTES = 8 * 1024 * 1024
PIECE_MAX_S = 20.0
PIECE_MIN_S = 4.0
LANG = re.compile(r"<?\s*\|([a-z]{2,3})\|>")
TAGS = re.compile(r"<?\s*\|[a-z]{2,3}\|>|<[^>]*>")
DIGITS = str.maketrans({"ب": "6", "к": "8"})


def decode_audio(data: bytes) -> np.ndarray:
    """Any supported recording -> float32 mono at 16 kHz."""
    try:
        samples, rate = sf.read(io.BytesIO(data), dtype="float32", always_2d=True)
        mono = samples.mean(axis=1)
    except Exception:
        if not shutil.which("ffmpeg"):
            raise ValueError("unsupported audio format (install ffmpeg, or send WAV)")
        proc = subprocess.run(
            ["ffmpeg", "-v", "error", "-i", "pipe:0", "-f", "f32le", "-ac", "1", "-ar", str(SAMPLE_RATE), "pipe:1"],
            input=data, capture_output=True, timeout=60,
        )
        if proc.returncode != 0 or not proc.stdout:
            raise ValueError("could not decode audio")
        return np.frombuffer(proc.stdout, dtype=np.float32).copy()
    if rate != SAMPLE_RATE:
        n = int(round(len(mono) * SAMPLE_RATE / rate))
        mono = np.interp(np.linspace(0, len(mono) - 1, n), np.arange(len(mono)), mono).astype(np.float32)
    return mono.astype(np.float32)


def split_at_pauses(audio: np.ndarray) -> list[np.ndarray]:
    """Cut into pieces of at most PIECE_MAX_S, preferring the quietest 100 ms near the limit."""
    max_len, min_len = int(PIECE_MAX_S * SAMPLE_RATE), int(PIECE_MIN_S * SAMPLE_RATE)
    if len(audio) <= max_len:
        return [audio]
    frame = SAMPLE_RATE // 10
    pieces, start = [], 0
    while len(audio) - start > max_len:
        lo, hi = start + min_len, start + max_len
        n = (hi - lo) // frame
        energy = [float(np.mean(np.abs(audio[lo + i * frame: lo + (i + 1) * frame]))) for i in range(n)]
        cut = lo + int(np.argmin(energy)) * frame + frame // 2
        pieces.append(audio[start:cut])
        start = cut
    pieces.append(audio[start:])
    return pieces


class Transcriber:
    def __init__(self, model_dir: str, threads: int, beam: int):
        search = dict(decoding_method="modified_beam_search", max_active_paths=beam) if beam > 1 else \
            dict(decoding_method="greedy_search")
        self.rec = sherpa_onnx.OfflineRecognizer.from_transducer(
            encoder=f"{model_dir}/encoder.onnx", decoder=f"{model_dir}/decoder.onnx",
            joiner=f"{model_dir}/joiner.onnx", tokens=f"{model_dir}/tokens.txt",
            num_threads=threads, model_type="nemo_transducer", **search)
        self.lock = threading.Lock()  # one decode at a time keeps memory and latency predictable

    def transcribe(self, audio: np.ndarray) -> tuple[str, str | None]:
        texts, language = [], None
        with self.lock:
            for piece in split_at_pauses(audio):
                if len(piece) < SAMPLE_RATE // 5:
                    continue
                stream = self.rec.create_stream()
                stream.accept_waveform(SAMPLE_RATE, piece)
                self.rec.decode_stream(stream)
                raw = stream.result.text
                m = LANG.search(raw)
                if m and language is None:
                    language = m.group(1)
                clean = TAGS.sub("", raw).translate(DIGITS)
                clean = re.sub(r"\s+", " ", clean).strip()
                if clean:
                    texts.append(clean)
        return " ".join(texts), language


def make_handler(tr: Transcriber, token: str | None):
    class Handler(BaseHTTPRequestHandler):
        def _send(self, code: int, body: dict):
            payload = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def _authorised(self) -> bool:
            if not token:
                return True
            got = self.headers.get("Authorization", "")
            return hmac.compare_digest(got, f"Bearer {token}")

        def do_GET(self):
            if self.path == "/health":
                self._send(200, {"ok": True})
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self):
            if self.path != "/transcribe":
                return self._send(404, {"error": "not found"})
            if not self._authorised():
                return self._send(401, {"error": "unauthorised"})
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = 0
            if length <= 0 or length > MAX_BODY_BYTES:
                return self._send(413, {"error": "empty or too large"})
            data = self.rfile.read(length)
            try:
                audio = decode_audio(data)
            except ValueError as err:
                return self._send(415, {"error": str(err)})
            duration = len(audio) / SAMPLE_RATE
            if duration > MAX_SECONDS + 1:
                return self._send(413, {"error": f"longer than {MAX_SECONDS} seconds"})
            text, language = tr.transcribe(audio)
            self._send(200, {"text": text, "language": language, "duration_s": round(duration, 2)})

        def log_message(self, fmt, *args):  # never log request content
            pass

    return Handler


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model-dir", required=True)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--token", default=None)
    ap.add_argument("--threads", type=int, default=4)
    ap.add_argument("--beam", type=int, default=4)
    args = ap.parse_args()
    tr = Transcriber(args.model_dir, args.threads, args.beam)
    print(f"Tok234 ready on http://{args.host}:{args.port}  (auth: {'token' if args.token else 'none'})", flush=True)
    ThreadingHTTPServer((args.host, args.port), make_handler(tr, args.token)).serve_forever()


if __name__ == "__main__":
    main()
