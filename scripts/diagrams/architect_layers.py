"""Layers diagram. Usage: python architect_layers.py <docs-dir> <html-dir> [--png]"""
import sys

from drawio_lib import GREY, Diagram

args = [a for a in sys.argv[1:] if not a.startswith("--")]
W = 2500
d = Diagram("cfn hooks layers", W, 1600)
d.title_bar("CloudFormation Hooks - layered view", draft="planned")
LANES = [("Actors", "user"), ("Interception<br>(member account)", "mgmt"), ("Decision<br>(member account)", "compute"),
         ("Data and messages<br>(Shared Services)", "db"), ("Delivery and<br>operation", "net")]
COL = {"A": 380, "B": 920, "C": 1460, "D": 2000}
TOP, LH, GAP, BW, BH = 110, 180, 20, 400, 100
ly = [TOP + i * (LH + GAP) for i in range(5)]
st = [d.lane(f"lane{i}", ly[i], LH, n, t) for i, (n, t) in enumerate(LANES)]


def node(cid, lane, col, title, role, ext=False):
    d.node(cid, COL[col], ly[lane] + 40, BW, BH, title, role, stroke=GREY if ext else st[lane], dashed=ext)


node("dep", 0, "A", "Whoever deploys stacks", "people and pipelines", True)
node("own", 0, "C", "Owner", "loads exceptions, approves prod", True)
node("mail", 0, "D", "Owner mailbox", "findings and execution errors", True)
node("hw", 1, "A", "Hooks that warn", "6 resource types; stack tags once")
node("hb", 1, "B", "Hooks that block", "prod only, types in FAIL only")
node("fn", 2, "A", "Check function", "9 controls, always answers in 20 s")
node("ex", 3, "C", "Exceptions table", "each account reads only its own")
node("sns", 3, "D", "Findings topic", "findings and execution errors")
node("ss", 4, "A", "Two StackSets", "Dev, days, approval, prod", True)
node("pk", 4, "B", "Package buckets", "code by hash, one per Region")
node("pt", 4, "C", "Controls portal", "reads exceptions, shows catalog", True)
node("ci", 4, "D", "GitHub Actions", "package and catalog, from main only", True)

m = [y + 90 for y in ly]
E = dict(num="auto")
d.edge("dep", "hw", (0.5, 1), (0.5, 0), **E, lp=-0.5)
d.edge("hw", "fn", (0.5, 1), (0.5, 0), **E, lp=-0.5)
d.edge("hb", "fn", (0.5, 1), (1, 0.3), [(1120, ly[2] + 70)], **E, lp=0.4)
d.edge("fn", "ex", (1, 0.5), (0.5, 0), [(1660, m[2])], **E)
d.edge("fn", "sns", (0.5, 1), (0.25, 1), [(580, ly[3] + 165), (2100, ly[3] + 165)], **E, kind="event")
d.edge("sns", "mail", (1, 0.5), (1, 0.5), [(2430, m[3]), (2430, m[0])], **E, kind="event")
d.edge("own", "ex", (0.75, 1), (0.75, 0), **E, lp=-0.8)
d.edge("pt", "ex", (0.5, 0), (0.5, 1), **E, lp=-0.5)
d.edge("ci", "pt", (0, 0.5), (1, 0.5), **E, kind="control")
d.edge("ci", "pk", (0.5, 1), (0.5, 1), [(2200, ly[4] + 165), (1120, ly[4] + 165)], **E, kind="control")
d.edge("ss", "hw", (0, 0.5), (0, 0.5), [(340, m[4]), (340, m[1])], **E, kind="control")
bottom = d.legend(40, ly[4] + LH + 10, W - 80, [
    (1, "A stack operation reaches CloudFormation."),
    ((2, 3), "The hooks call the same function; each evaluates only the controls of its mode."),
    (4, "With a finding, it looks for a valid exception."),
    (5, "It publishes findings that have no exception, and its own execution errors."),
    (6, "Email to the owner."),
    (7, "The owner writes exceptions through the loader role only."),
    (8, "The portal reads the exceptions."),
    ((9, 10), "Jobs on main deliver the catalog and the package."),
    (11, "The StackSets install hooks and function: development accounts first, production after several days, a review and approval, with the package of their Region."),
], notes=["Everything starts in WARN; dev never blocks."], title="Flow legend and notes")
d.h = bottom + 40
d.write(args[0], "architect_layers", png="--png" in sys.argv, html_dir=args[1])
