"""محرّك مراجعة دفاعي محلي من SMART TIME."""

import base64

import binascii

import json

import re

def _unique(pairs):
    result = {}
    for key, val in pairs:
        if key in result:
            raise ValueError("JSON يحوي حقلاً مكرراً.")
        result[key] = val
    return result

def _object(value, name):
    if not isinstance(value, dict):
        raise ValueError(f"الحقل {name} يجب أن يكون كائناً.")
    return value

def _array(value, name):
    if not isinstance(value, list):
        raise ValueError(f"الحقل {name} يجب أن يكون قائمة.")
    return value

def _doc(text):
    return _object(json.loads(text, object_pairs_hook=_unique), "الجذر")

def _f(severity, message, fix=None):
    result = {"severity": severity, "message": message}
    if fix is not None:
        result["fix"] = fix
    return result

def _compose(text):
    data = _doc(text)
    services = _object(data.get("services"), "services")
    findings = []
    for n, raw in enumerate(services.values(), 1):
        row = _object(raw, "services.*")
        if row.get("privileged") is True:
            findings.append(_f("high", f"الخدمة {n}: privileged مفعّل.", "ألغِه وحدد الإمكانيات المحددة فقط."))
        if row.get("network_mode") == "host" or row.get("pid") == "host" or row.get("ipc") == "host":
            findings.append(_f("medium", f"الخدمة {n}: مشاركة نطاق شبكي أو نظامي مع المضيف."))
        caps = _array(row.get("cap_add") or [], "cap_add")
        if any(isinstance(c, str) and c.upper().removeprefix("CAP_") in {"ALL", "SYS_ADMIN", "SYS_PTRACE", "NET_ADMIN"} for c in caps):
            findings.append(_f("medium", f"الخدمة {n}: صلاحيات نواة موسعة.", "راجع ضرورة الصلاحيات المضافة."))
        for mount in _array(row.get("volumes") or [], "volumes"):
            if isinstance(mount, str):
                src, _, tail = mount.partition(":")
                writable = "ro" not in tail.rsplit(":", 1)[-1].split(",")
            elif isinstance(mount, dict):
                if mount.get("type") != "bind":
                    continue
                src = mount.get("source")
                writable = mount.get("read_only") is not True
            else:
                raise ValueError("قيمة volume يجب أن تكون نصاً أو كائناً.")
            if isinstance(src, str) and src in {"/var/run/docker.sock", "/run/docker.sock"}:
                findings.append(_f("high", f"الخدمة {n}: مقبس محرك الحاويات متاح داخل الخدمة.",
                                   "لا تمرر مقبس Docker للتطبيقات غير المخصصة لإدارة الحاويات."))
            elif writable and isinstance(src, str) and (src == "/" or src.startswith(("/etc", "/var/lib", "/proc", "/sys"))):
                findings.append(_f("high", f"الخدمة {n}: ربط مضيف حساس قابل للكتابة."))
        opts = _array(row.get("security_opt") or [], "security_opt")
        if not any(x in ("no-new-privileges:true", "no-new-privileges=true") for x in opts):
            findings.append(_f("low", f"الخدمة {n}: لا يظهر no-new-privileges في الإعداد.",
                               "قيّم تفعيله لمنع رفع الامتيازات داخل الحاوية."))
    return findings, {"services_checked": len(services), "limitation": "لا يقرأ النظام الفعلي ولا يحل القيم المرجعية."}

def audit(text: str) -> dict:
    if not isinstance(text, str) or not text.strip():
        raise ValueError("المدخل فارغ أو ليس نصاً.")
    findings, details = _compose(text)
    return {"summary": 'عزل خدمات Compose' + f": {len(findings)} ملاحظة ضمن القواعد المدعومة.", "findings": findings, "details": details}
