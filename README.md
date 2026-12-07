# AI AWS Cloud Security Auditor

A defensive cloud security auditing starter using Python, FastAPI, Boto3, SQLite, and optional OpenRouter AI explanations. It checks selected AWS S3, IAM, EC2 security group, and CloudTrail configurations.

## Features
- Mock audit mode for local testing without AWS credentials
- Optional live AWS mode using Boto3
- S3 public access block, default encryption, and public bucket policy checks
- IAM user MFA and attached AdministratorAccess checks
- EC2 security group public ingress checks for sensitive ports
- CloudTrail trail presence and logging status checks
- Dashboard, severity counts, CSV export, optional AI summary
- Pytest tests and Docker support

## Windows setup
Python 3.11 or 3.12 recommended.
```powershell
cd D:\AI-AWS-Cloud-Security-Auditor
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
uvicorn app.main:app --reload
```
If PowerShell blocks activation:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```
Open http://127.0.0.1:8000 and run **Mock demo** first.

## Optional AI
Set `OPENROUTER_API_KEY` in `.env`, then restart the app. Without a key, deterministic fallback guidance works. Never commit `.env`.

## Live AWS mode (read-only)
Use a dedicated AWS role/profile with only the permissions needed by the checks. Configure credentials using the standard AWS credential chain; do not paste keys into source files. Select AWS mode and enter a region.

Read permissions to review with your cloud administrator include:
- S3: `s3:ListAllMyBuckets`, `s3:GetPublicAccessBlock`, `s3:GetEncryptionConfiguration`, `s3:GetBucketPolicyStatus`
- IAM: `iam:ListUsers`, `iam:ListMFADevices`, `iam:ListAttachedUserPolicies`
- EC2: `ec2:DescribeSecurityGroups`
- CloudTrail: `cloudtrail:DescribeTrails`, `cloudtrail:GetTrailStatus`

The application uses read/list/describe/get calls and does not change AWS resources. Permission errors may prevent checks; an unverified check must not be treated as secure.

## Tests
```powershell
pytest -q
```

## Docker
```powershell
docker build -t ai-aws-cloud-security-auditor .
docker run --rm -p 8000:8000 --env-file .env ai-aws-cloud-security-auditor
```

## GitHub
```powershell
git init
git add .
git commit -m "Initial commit: AI AWS Cloud Security Auditor"
git branch -M main
git remote add origin https://github.com/YOUR-USERNAME/AI-AWS-Cloud-Security-Auditor.git
git push -u origin main
```
Create the repository first and replace YOUR-USERNAME.

## Safety and limitations
Only audit accounts you own or are authorized to assess. This starter performs selected read-only configuration checks; it is not a complete AWS security assessment or compliance certification. Findings can have false positives/negatives and must be validated. AI output is advisory. Add authentication, authorization, audit logging, secrets management, robust error handling, and hardened deployment before production use.
