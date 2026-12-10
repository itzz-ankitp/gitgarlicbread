# AI-Powered Examination Monitoring System

A local-first, event-based examination monitoring prototype using OpenCV, Ultralytics YOLOv8/ByteTrack, optional YOLOv8-Pose observations, FastAPI, Streamlit, SQLite, and an optional OpenAI-compatible NVIDIA inference endpoint.

The system reports observable detections and review signals, not cheating. A score is a configurable review priority, never a probability or finding. Head/hand motion and an empty camera scene are zero-point observations. Do not use face recognition, gaze as evidence, or automated disciplinary decisions. Obtain informed consent, restrict access, set retention limits, and require human review.

## Architecture

```text
Webcam / CCTV / prerecorded video
  -> OpenCV capture per camera worker
  -> YOLOv8 detection + ByteTrack IDs and optional YOLOv8-Pose
  -> time-windowed motion observations
  -> configurable event review score
  -> optional NVIDIA-compatible LLM summary (local fallback)
  -> FastAPI -> Streamlit dashboard -> SQLite + CSV/PDF reports
```

## Requirements and installation

Python 3.10+ is recommended. YOLO inference is computationally intensive; a supported NVIDIA GPU is optional, and CPU inference may be slow. The first run downloads pretrained weights from Ultralytics. Confirm that your environment can access the model download source before starting a camera.

From this directory:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install torch torchvision --index-url https://download.pytorch.org/whl/cpu
pip install -r requirements.txt
cp .env.example .env
```

Set `API_ACCESS_TOKEN` in `.env` to a unique long random value. For example, generate it with `openssl rand -hex 32`. The dashboard and API use this token; the API binds to loopback by default. Do not expose it directly to the internet. Use HTTPS and an authenticated access gateway for shared deployments. Protect the database and any separately retained recordings with OS-level access controls and encryption.

## NVIDIA LLM configuration

The adapter sends OpenAI-compatible chat-completions JSON to the NVIDIA hosted endpoint `https://integrate.api.nvidia.com/v1/chat/completions`. The `.env.example` uses NVIDIA's catalog model ID `nvidia/nemotron-3-ultra-550b-a55b`; confirm it is available to your account and replace it with the ID exposed by your NVIDIA catalog or NIM deployment if needed. Set `NVIDIA_API_KEY` to enable it. Never put the key in the browser or commit `.env`.

To use another OpenAI-compatible Qwen/Llama deployment, set `LLM_BASE_URL`, `NVIDIA_API_KEY` (the adapter's generic bearer key), and `NVIDIA_MODEL_ID` to that provider's endpoint, key, and model ID. Without credentials/model ID, or if the request fails, a local non-LLM summary is used.

## Launch

Run these commands in separate terminals, from this project directory, with the virtual environment active.

```bash
uvicorn proctoring.api:app --host 127.0.0.1 --port 8000
```

```bash
streamlit run streamlit_app.py --server.address 127.0.0.1 --server.port 8501
```

Open `http://127.0.0.1:8501`. Paste the same access token configured in `.env` if the dashboard does not pick it up automatically. Start a webcam with source `0`, or enter a camera index, video file path, or RTSP URL. Multiple camera IDs can run independent workers. For an RTSP feed, configure camera credentials outside source control and secure the network path.

## Test mode and API

Use a prerecorded video file as the camera source in the dashboard, or start one over the API:

```bash
export API_ACCESS_TOKEN="your-configured-token"
curl -X POST http://127.0.0.1:8000/api/cameras/test-video/start \
  -H "Authorization: Bearer $API_ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"source":"/absolute/path/to/sample.mp4","student_id":"TEST-001","exam_id":"DEMO"}'
```

The backend exposes `/health`, `/api/cameras`, `/api/events`, `/api/summary`, verification updates, report generation, and CSV/PDF downloads. All routes except `/health` require the bearer token. A camera with an unavailable source or missing model dependency reports its error in camera status rather than inventing detections.

Run tests without a camera, model download, or API key:

```bash
python -m unittest discover -s tests -v
```

## Detection limits and custom training

The default COCO-pretrained YOLOv8 model recognizes classes such as person, cell phone, book, and laptop. It does not have a reliable examination-paper or unauthorized-item class. A `paper`/`paper_sheet` observation is scored only if the active custom model emits that class; books and laptops are logged as observations, not automatically treated as unauthorized. Detection confidence is not a probability that misconduct occurred.

Prepare an Ultralytics-format dataset with labeled images and YOLO bounding-box annotations. Edit `configs/exam_dataset.yaml` to point at the dataset and set class names/order to match the labels. For example:

```bash
python train.py --data configs/exam_dataset.yaml --model yolov8n.pt --epochs 50 --imgsz 640
```

The resulting `best.pt` is typically under `runs/train/exam-objects/weights/`. Set `YOLO_MODEL` to that path and restart the API. Collect data with consent, check label quality, split train/validation by person/session rather than near-duplicate frames, measure false positives on permitted materials, and do not deploy without independent evaluation. Pose motion uses tracked COCO keypoints and is only a coarse observation; it is not a gaze estimator or intent detector.

## Operational cautions

- This prototype does not identify a student from their face. Student references are entered by an authorized operator.
- The SQLite database stores event metadata, not video. Recording/retention is deliberately outside this prototype; if added, encrypt recordings and enforce deletion schedules.
- The included shared bearer token is a basic local access gate, not a multi-user identity/role system. Use an institutional identity gateway and audit controls before real examinations.
- Validate local privacy, accessibility, consent, retention, incident response, and institutional policy requirements before use.
