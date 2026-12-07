import csv,io
from fastapi import FastAPI,HTTPException
from fastapi.responses import HTMLResponse,StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel,Field
from app.config import BASE
from app.db import init,conn
from app.auditors.mock import run_mock
from app.auditors.aws import run_aws
from app.services.ai import summary
class AuditInput(BaseModel):
    mode:str=Field(default="mock",pattern="^(mock|aws)$")
    region:str=Field(default="us-east-1",min_length=3,max_length=30)
app=FastAPI(title="AI AWS Cloud Security Auditor",version="1.0.0")
app.mount("/static",StaticFiles(directory=str(BASE/"frontend")),name="static")
@app.on_event("startup")
def startup(): init()
@app.get("/",response_class=HTMLResponse)
def home(): return (BASE/"frontend"/"index.html").read_text(encoding="utf-8")
@app.get("/api/health")
def health(): return {"status":"ok"}
@app.post("/api/audit")
def audit(req:AuditInput):
    try: items=run_mock(req.region) if req.mode=="mock" else run_aws(req.region)
    except Exception as e: raise HTTPException(400,f"Audit failed: {type(e).__name__}: {e}")
    with conn() as c:
        c.execute("DELETE FROM findings")
        for x in items: c.execute("INSERT INTO findings(check_id,title,severity,resource,description,recommendation,source) VALUES(:check_id,:title,:severity,:resource,:description,:recommendation,:source)",x)
    return {"mode":req.mode,"region":req.region,"count":len(items),"findings":items}
@app.get("/api/findings")
def findings():
    with conn() as c: rows=c.execute("SELECT * FROM findings ORDER BY CASE severity WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 ELSE 4 END,id").fetchall()
    return [dict(x) for x in rows]
@app.get("/api/ai-summary")
def ai_summary():
    with conn() as c: items=[dict(x) for x in c.execute("SELECT * FROM findings").fetchall()]
    return {"summary":summary(items)}
@app.get("/api/report.csv")
def report():
    with conn() as c: rows=c.execute("SELECT * FROM findings").fetchall()
    s=io.StringIO(); w=csv.writer(s); w.writerow(["Check","Finding","Severity","Resource","Description","Recommendation","Source"])
    for x in rows: w.writerow([x[k] for k in ("check_id","title","severity","resource","description","recommendation","source")])
    return StreamingResponse(iter([s.getvalue()]),media_type="text/csv",headers={"Content-Disposition":"attachment; filename=aws_security_audit.csv"})
