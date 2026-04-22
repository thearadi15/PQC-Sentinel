from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from models import ScanRequest, ScanSummary
from scanner_core import PQCScannerEngine
import json
import os
from typing import List

app = FastAPI(title="PQC Scanner API")

# Enable CORS for React frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

engine = PQCScannerEngine()
DB_FILE = "scan_results.json"

def save_scan(result: dict):
    data = []
    if os.path.exists(DB_FILE):
        with open(DB_FILE, "r") as f:
            try:
                data = json.load(f)
            except:
                data = []
    data.append(result)
    with open(DB_FILE, "w") as f:
        json.dump(data, f, indent=4)

@app.post("/scan", response_model=dict)
async def start_scan(request: ScanRequest, background_tasks: BackgroundTasks):
    """Triggers a new PQC scan for a target."""
    # Run scan in background as it might take time
    async def run_and_save():
        result = await engine.scan_target(request.target, request.ports)
        save_scan(result)
        
    background_tasks.add_task(run_and_save)
    return {"message": "Scan initiated", "target": request.target}

@app.get("/scans", response_model=List[dict])
async def get_all_scans():
    """Returns history of all scans."""
    if not os.path.exists(DB_FILE):
        return []
    with open(DB_FILE, "r") as f:
        return json.load(f)

@app.get("/scans/{scan_id}", response_model=dict)
async def get_scan(scan_id: str):
    """Returns details of a specific scan."""
    if not os.path.exists(DB_FILE):
        raise HTTPException(status_code=404, detail="No scans found")
    with open(DB_FILE, "r") as f:
        data = json.load(f)
        for scan in data:
            if scan["scan_id"] == scan_id:
                return scan
    raise HTTPException(status_code=404, detail="Scan ID not found")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
