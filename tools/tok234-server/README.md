# Tok234 voice-note server

Reads voice notes in Nigerian English, Hausa, Igbo, Yorùbá and Nigerian Pidgin for KòbòGuard, using
[Ray-Tala/Tok234](https://huggingface.co/Ray-Tala/Tok234) (8-bit ONNX, about 922 MB, needs about 1.2 GB of RAM).
The recording stays on your own machine; only the text goes on to the normal checks.

## Licence: read this first

Tok234 is **CC BY-NC-SA 4.0: non-commercial use only**. A public or paid KòbòGuard, or one run by a company,
is not covered. The authors offer a commercial version (info@talaresearch.com). Get that settled before launch.

## Run it

```bash
cd tools/tok234-server
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# one-time model download (about 922 MB)
pip install -U huggingface_hub
huggingface-cli download Ray-Tala/Tok234 --include "tok234-int8/*" --local-dir ./model

python server.py --model-dir ./model/tok234-int8 --port 8765
```

Then add to `.env.local` and restart `npm run dev`:

```
KOBOGUARD_TOK234_URL=http://127.0.0.1:8765
```

Check it: `curl http://127.0.0.1:8765/health`

## Notes

- The web page records and uploads 16 kHz WAV, which needs nothing else. Telegram voice notes (OGG/Opus) are
  read directly; WebM, MP4/M4A and MP3 need `ffmpeg` on the PATH.
- Recordings are limited to 60 seconds. The server cuts them into pieces of at most 20 seconds at pauses, as the
  model card advises.
- It listens on 127.0.0.1 only. To serve it from another machine, set `--host`, `--token` and
  `KOBOGUARD_TOK234_TOKEN`, and put it behind HTTPS. It cannot run on Vercel: host it on the same box as the
  Docker deployment, or on its own small VM.
- Yorùbá, Hausa and Igbo are transcribed correctly, but KòbòGuard's fast rule checks are written for English and
  Pidgin. Those transcripts rely on the cloud AI check, so expect weaker results than for English or Pidgin.
