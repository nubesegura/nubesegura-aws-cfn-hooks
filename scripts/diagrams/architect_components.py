"""Components diagram. Usage: python architect_components.py <docs-dir> <html-dir> [--png]"""
import sys

from drawio_lib import Diagram

args = [a for a in sys.argv[1:] if not a.startswith("--")]
W = 2900
d = Diagram("cfn hooks AWS components", W, 2000)
d.title_bar("CloudFormation Hooks - AWS components (no VPC)", draft="planned")

d.container("mem", 440, 120, 1080, 1210, "Member account, development or production (TB1) - same stack in us-east-2, us-east-1, us-west-2", "account")
d.container("mst", 480, 180, 1000, 1110, "StackSet instance: cfnhooks-&lt;env&gt;", "stack")
d.container("sh", 1680, 120, 860, 1210, "Shared Services account (TB2)", "account")
d.container("cen", 1720, 180, 780, 720, "us-east-2: stk-useast2-cfnhooks-central-org", "stack")
d.container("reg", 1720, 940, 780, 350, "Each Region: stk-&lt;region&gt;-cfnhooks-regional-org", "stack")


def ext(cid, x, y, w, h, label):
    d.box(cid, x, y, w, h, label, fill="#fafafa", stroke="#7f7f7f", dashed=True, valign="middle", align="center", bold=False)


ext("dep", 40, 330, 280, 100, "Whoever deploys stacks<br>(people, pipelines)")
ext("pipe", 40, 1080, 280, 100, "StackSets deployer<br>(other repository)<br>reads the prod modes")
ext("modes", 40, 1220, 280, 90, "Prod modes: SSM SecureString<br>in Shared Services, us-east-2 (TB6)")
ext("own", 2620, 330, 240, 100, "Owner (TB3)<br>SSO, loader command")
ext("mail", 2620, 730, 240, 100, "Owner mailbox (TB7)")
ext("portal", 2620, 560, 240, 90, "Controls portal<br>(other repository)")
ext("gh", 2620, 1060, 240, 110, "GitHub Actions (TB4)<br>public repository<br>environment infra")

d.icon("cfn", 620, 380, "cloudformation", "mgmt", "CloudFormation<br>2 warn, 2 block hooks")
d.icon("fn", 960, 380, "lambda", "compute", "fnc-&lt;region&gt;-<br>cfnhooks-check-&lt;env&gt;", lab="above")
d.icon("ssm", 960, 740, "systems_manager", "mgmt", "Account reads: EC2, RDS, EKS,<br>S3, SSM, DescribeStacks;<br>stack template by presigned URL")
d.icon("log", 620, 740, "cloudwatch", "mgmt", "Function log<br>JSON, 90 days")
d.icon("iam", 620, 1100, "identity_and_access_management", "sec", "Roles check and invoke<br>with boundary")
d.icon("ver", 960, 1100, "lambda", "compute", "Function version<br>code hash verified", lab="above")

d.icon("ex", 1900, 380, "dynamodb", "db", "tb-...-<br>exceptions-org")
d.icon("kms", 2130, 740, "mxgraph.aws4.key_management_service", "sec", "alias/kms-...-<br>cfnhooks-data-org")
d.icon("role", 2300, 380, "identity_and_access_management", "sec", "iamr-...-loader-org<br>audit log 90 days")
d.icon("find", 1900, 740, "sns", "integ", "sns-...-findings-org")
d.icon("pkg", 2300, 1100, "s3", "storage", "bckt-&lt;region&gt;-<br>cfnhooks-packages", lab="above")

E = dict(num="auto")
d.edge("dep", "cfn", (1, 0.5), (0, 0.5), **E, lp=-0.3)
d.edge("cfn", "fn", (1, 0.5), (0, 0.5), **E)
d.edge("fn", "ssm", (0.25, 1), (0.25, 0), [], **E, lp=0.5)
d.edge("fn", "ex", (1, 0.5), (0, 0.5), **E)
d.edge("fn", "find", (1, 0.8), (0, 0.5), [(1600, 403.4), (1600, 740)], **E, kind="event", lp=0.5)
d.edge("find", "mail", (0.5, 0), (0, 0.5), [(1900, 640), (2560, 640), (2560, 780)], **E, kind="event")
d.edge("own", "role", (0, 0.5), (1, 0.5), **E)
d.edge("role", "ex", (0, 0.5), (1, 0.5), **E)
d.edge("portal", "ex", (0, 0.5), (0.5, 0), [(2580, 605), (2580, 270), (1900, 270)], **E, lp=0.3)
d.edge("gh", "pkg", (0, 0.4), (1, 0.5), [(2480, 1104), (2480, 1100)], **E, kind="control")
d.edge("pkg", "ver", (0.5, 1), (0.5, 1), [(2300, 1250), (960, 1250)], **E, kind="control")
d.edge("pipe", "mst", (1, 0.5), (0, round((1130 - 180) / 1110, 4)), **E, kind="control", lp=-0.4)
d.edge("gh", "portal", (1, 0.5), (1, 0.5), [(2880, 1115), (2880, 605)], **E, kind="external")

d.edge("ex", "kms", (1, 0.9), (0.5, 0), [(2130, 411.2)], **E, lp=0.3)
d.edge("modes", "pipe", (0.5, 0), (0.5, 1), **E, kind="control")

bottom = d.legend(40, 1370, W - 80, [
    (1, "A stack is created or updated. Properties, template and names are untrusted input."),
    (2, "CloudFormation calls the function version before the resource (security controls) or once per stack (tags)."),
    (3, "Read-only calls to judge the control. One DescribeStacks and one template download per stack operation."),
    (4, "Only with a finding: exact read of the exception, own account's partition only."),
    ((5, 6), "Finding not excepted: one email. Execution error of the function: one email per reason and hour in each instance. Same topic."),
    ((7, 8), "The owner loads exceptions; audit record first."),
    (9, "The portal reads the exceptions (Scan)."),
    (10, "Job on main uploads the package under its hash, one bucket per Region."),
    (11, "Lambda copies the package from the bucket of its Region (TB5)."),
    (12, "Two StackSets install the member stack: development first; production after several days, a review and approval. Never both at once."),
    (13, "Job on main delivers the catalog with the prod mode; public log shows only counts."),
    (14, "One customer key encrypts the exceptions table."),
    (15, "The deployer reads the prod modes at run time; they are in no repository."),
], notes=["Boxes with grey dashed border belong to others. The function has no public entry point.",
          "Blocking hooks exist only in prod and only for controls moved to FAIL; everything starts in WARN."])
d.h = bottom + 40
d.write(args[0], "architect_components", png="--png" in sys.argv, html_dir=args[1])
