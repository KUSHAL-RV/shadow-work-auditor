import logging
import uvicorn
from fastapi import FastAPI, Request

app = FastAPI(title="Shadow-Work Webhook Receiver")
logging.basicConfig(level=logging.INFO)
log = logging.getLogger("webhook-receiver")

@app.post("/webhook")
async def receive_webhook(request: Request):
    body = await request.body()
    signature = request.headers.get("x-shadow-work-signature", "missing")
    log.info(f"Received webhook alert! Signature: {signature}")
    log.info(f"Payload: {body.decode()}")
    return {"status": "received"}

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8080)
