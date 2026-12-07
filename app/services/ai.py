from app.config import AI_KEY,AI_MODEL
def summary(items):
    fallback="Prioritize Critical and High findings. Validate each issue in the AWS console, confirm business impact, and remediate through your approved change process. AI output is advisory."
    if not AI_KEY: return fallback+"\n\nAI is disabled; set OPENROUTER_API_KEY in .env to enable."
    try:
        from openai import OpenAI
        prompt="As a defensive AWS security assistant, summarize and prioritize these findings with safe corrective recommendations. Do not propose destructive actions. "+str(items[:30])
        c=OpenAI(base_url="https://openrouter.ai/api/v1",api_key=AI_KEY)
        r=c.chat.completions.create(model=AI_MODEL,messages=[{"role":"user","content":prompt}],temperature=.2)
        return r.choices[0].message.content or fallback
    except Exception as e: return fallback+f"\nAI unavailable ({type(e).__name__})."
