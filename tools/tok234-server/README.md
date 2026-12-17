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

## Running it on a laptop that sleeps

The app copes with the server being away. Every 30 seconds, and whenever the tab comes back into view, the page
checks `/health`; if the server doesn't answer, the voice buttons say "Voice notes: offline right now". If it
goes down during a check, the result tells the user to type what was said, and an unread voice note is never
treated as safe.

To start it automatically at login and restart it if it crashes (a closed laptop still pauses it):

```bash
chmod +x run.sh
sed "s|/path/to/koboguard/tools/tok234-server|$PWD|g" com.koboguard.tok234.plist > ~/Library/LaunchAgents/com.koboguard.tok234.plist
launchctl load ~/Library/LaunchAgents/com.koboguard.tok234.plist
```

Stop it with `launchctl unload ~/Library/LaunchAgents/com.koboguard.tok234.plist`. Logs: `/tmp/koboguard-tok234.log`.
For a public KòbòGuard that must work while your laptop is shut, host the server on an always-on machine instead.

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
