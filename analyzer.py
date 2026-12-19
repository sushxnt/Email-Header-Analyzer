import re
from email.parser import HeaderParser ,  BytesHeaderParser
from email.utils import parseaddr


#---Parsing---#

def parse_headers(raw:str):
    """Parse pasted header text."""
    return HeaderParser().parsestr(raw)



def parse_eml(data:bytes):
    """Parse the bytes of an eml file """
    return BytesHeaderParser().parsebytes(data)


def get_header_table(msg) -> list[dict]:
    """Every header as a {Header, Value} row, with line wraps collapsed."""
    return [{"Header": k, "Value": " ".join(v.split())} for k, v in msg.items()]



#---Authentication---#

def get_auth_results(msg)-> dict:
    """Extract the SPF, DKIM, and DMARC results from the Authentication-Results header."""
    results={"spf":"not found", "dkim":"not found", "dmarc":"not found"}
    for header in msg.get_all("Authentication-Results", []):
        text= "".join(header.split())
        for method in results:
            match=re.search(rf"\b{method}=(\w+)", text, re.IGNORECASE)
            if match and results[method]=="not found":
                results[method]=match.group(1).lower()

    return results


# ---Helpers---#

def get_domain(header_value: str) -> str:
    _, addr = parseaddr(header_value or "")
    return addr.rsplit("@", 1)[-1].lower() if "@" in addr else ""


def same_org(a: str, b: str) -> bool:
    """Rough match: equal, or one is a subdomain of the other."""
    return bool(a and b) and (a == b or a.endswith("." + b) or b.endswith("." + a))


def get_dkim_domains(msg) -> list[str]:
    domains = []
    for sig in msg.get_all("DKIM-Signature", []):
        m = re.search(r"\bd=([^;\s]+)", " ".join(sig.split()))
        if m:
            domains.append(m.group(1).lower())
    return domains


#---Spoof Detection---#


def detect_spoofing(msg,auth:dict):
    """Return (verdict,findings). Each finding is (severity,text)"""
    findings=[]
    from_dom=get_domain(msg.get("From"))
    rpath_dom=get_domain(msg.get("Return-Path"))
    reply_dom=get_domain(msg.get("Reply-To"))
    dkim_doms=get_dkim_domains(msg)



    #---Authentication Results---#


    if auth["dmarc"] == "fail":
        findings.append(("high", "DMARC failed: the sender's domain policy rejects this message."))
    if auth["spf"] == "fail":
        findings.append(("high", "SPF failed: the sending server is not authorized for this domain."))
    elif auth["spf"] in ("softfail", "neutral"):
        findings.append(("medium", f"SPF returned '{auth['spf']}': the sending server is not clearly authorized."))
    if auth["dkim"] == "fail":
        findings.append(("high", "DKIM failed: the message was altered or the signature is forged."))


     # Domain mismatches
    if rpath_dom and from_dom and not same_org(from_dom, rpath_dom):
        findings.append(("medium", f"From domain ({from_dom}) differs from Return-Path domain ({rpath_dom})."))
    if reply_dom and from_dom and not same_org(from_dom, reply_dom):
        findings.append(("medium", f"Reply-To domain ({reply_dom}) differs from From domain ({from_dom})."))
    if dkim_doms and from_dom and not any(same_org(from_dom, d) for d in dkim_doms):
        findings.append(("medium", f"DKIM signed by {', '.join(dkim_doms)}, not by the From domain ({from_dom})."))

    # Missing data
    if all(v == "not found" for v in auth.values()):
        findings.append(("low", "No SPF/DKIM/DMARC results found, so authenticity can't be confirmed."))

    # Verdict
    high = sum(1 for s, _ in findings if s == "high")
    medium = sum(1 for s, _ in findings if s == "medium")

    if auth["dmarc"] == "fail" or high >= 2:
        verdict = "likely_spoofed"
    elif high or medium:
        verdict = "suspicious"
    elif all(v == "not found" for v in auth.values()):
        verdict = "inconclusive"
    else:
        verdict = "likely_legit"

    return verdict, findings







