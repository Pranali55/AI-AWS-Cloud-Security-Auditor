"""Read-only AWS configuration checks. No resources are modified."""
from botocore.exceptions import ClientError, BotoCoreError
def finding(cid,title,sev,res,desc,fix):
    return dict(check_id=cid,title=title,severity=sev,resource=str(res),description=desc,recommendation=fix,source="aws")
def run_aws(region):
    import boto3
    s=boto3.Session(region_name=region); out=[]
    # S3: bucket public-access block, encryption, and public-policy status
    try: buckets=s.client("s3").list_buckets().get("Buckets",[])
    except (ClientError,BotoCoreError) as e: buckets=[]; out.append(finding("S3-ERR","Cannot list S3 buckets","Info","account",str(e),"Check read-only S3 permissions."))
    c=s.client("s3")
    for b in buckets:
        n=b["Name"]
        try:
            p=c.get_public_access_block(Bucket=n)["PublicAccessBlockConfiguration"]
            if not all(p.get(k,False) for k in ("BlockPublicAcls","IgnorePublicAcls","BlockPublicPolicy","RestrictPublicBuckets")):
                out.append(finding("S3-001","S3 public access block incomplete","High",n,"At least one public-access block control is disabled.","Review and enable all four public access block settings where appropriate."))
        except ClientError as e:
            code=e.response.get("Error",{}).get("Code","")
            if code=="NoSuchPublicAccessBlockConfiguration": out.append(finding("S3-001","S3 public access block missing","High",n,"No bucket public-access block configuration was found.","Configure all four public access block settings."))
        try: c.get_bucket_encryption(Bucket=n)
        except ClientError as e:
            if e.response.get("Error",{}).get("Code")=="ServerSideEncryptionConfigurationNotFoundError":
                out.append(finding("S3-002","S3 default encryption missing","Medium",n,"No default encryption configuration was found.","Configure default server-side encryption."))
        try:
            if c.get_bucket_policy_status(Bucket=n).get("PolicyStatus",{}).get("IsPublic"):
                out.append(finding("S3-003","S3 bucket policy is public","Critical",n,"AWS reports the bucket policy grants public access.","Remove unintended public principals and actions."))
        except ClientError: pass
    # IAM: users without MFA and direct AdministratorAccess attachment
    iam=s.client("iam")
    try: users=iam.list_users().get("Users",[])
    except (ClientError,BotoCoreError) as e: users=[]; out.append(finding("IAM-ERR","Cannot list IAM users","Info","account",str(e),"Check read-only IAM permissions."))
    for u in users:
        n=u["UserName"]
        try:
            if not iam.list_mfa_devices(UserName=n).get("MFADevices"):
                out.append(finding("IAM-001","IAM user has no MFA device","High",n,"No MFA device is associated with this user.","Require MFA for human users; consider federated access."))
        except ClientError: pass
        try:
            policies=iam.list_attached_user_policies(UserName=n).get("AttachedPolicies",[])
            if any(x.get("PolicyArn","").endswith("policy/AdministratorAccess") for x in policies):
                out.append(finding("IAM-002","AdministratorAccess attached to IAM user","Critical",n,"The AWS managed AdministratorAccess policy is attached.","Apply least privilege and remove broad access when not required."))
        except ClientError: pass
    # EC2: internet ingress to sensitive ports or all ports
    ec2=s.client("ec2",region_name=region)
    try: groups=ec2.describe_security_groups().get("SecurityGroups",[])
    except (ClientError,BotoCoreError) as e: groups=[]; out.append(finding("EC2-ERR","Cannot inspect security groups","Info",region,str(e),"Check read-only EC2 permissions."))
    sensitive={22:"SSH",3389:"RDP",3306:"MySQL",5432:"PostgreSQL",1433:"MS SQL"}
    for g in groups:
        for p in g.get("IpPermissions",[]):
            start=p.get("FromPort"); end=p.get("ToPort")
            public=any(x.get("CidrIp")=="0.0.0.0/0" for x in p.get("IpRanges",[])) or any(x.get("CidrIpv6")=="::/0" for x in p.get("Ipv6Ranges",[]))
            if public and start is not None:
                labels=[v for k,v in sensitive.items() if start<=k<=(end if end is not None else start)]
                out.append(finding("EC2-001" if labels else "EC2-002","Sensitive port publicly exposed" if labels else "Public ingress allowed","Critical" if labels else "Medium",g.get("GroupId"),f"Public ingress on ports {start}-{end}; services: {', '.join(labels) or 'other'}.","Restrict source CIDRs to approved networks and required ports."))
    # CloudTrail: trail existence and logging state
    ct=s.client("cloudtrail",region_name=region)
    try:
        trails=ct.describe_trails(includeShadowTrails=False).get("trailList",[])
        if not trails: out.append(finding("CT-001","No CloudTrail trail found","High",region,"No trail was returned for this account/region view.","Enable an appropriately configured multi-region trail."))
        for t in trails:
            arn=t.get("TrailARN") or t.get("Name")
            try:
                if not ct.get_trail_status(Name=arn).get("IsLogging",False):
                    out.append(finding("CT-002","CloudTrail trail is not logging","High",arn,"CloudTrail reports logging is disabled.","Enable logging and verify log delivery."))
            except ClientError: pass
    except (ClientError,BotoCoreError) as e: out.append(finding("CT-ERR","Cannot inspect CloudTrail","Info",region,str(e),"Check read-only CloudTrail permissions."))
    return out
