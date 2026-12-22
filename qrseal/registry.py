"""Signed brand registry: the list behind the green "Verified: <brand>" verdict.

A registry file is {"v": "QRB1", "key": <key id>, "payload": <JSON text>, "sig": <base64url>}.
The payload is {"issued": unix, "expires": unix, "brands": {domain: {"name": str}}, "log": {"size": n,
"head": hex}}. A registry is valid for at most MAX_DAYS days, so a removed brand disappears from every
scanner within weeks, even from cached copies. "log" points at the public append-only log
(registry/log.jsonl) that the brand list was built from; see the log functions below.
The signature is ML-DSA (FIPS 204, context "QRB1") over the UTF-8 bytes of the payload text, so no
JSON canonicalisation is needed. Scanners pin the registry public keys below and show no brand at
all if the file is missing, unsigned, signed by an unknown key, tampered with or expired.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

from .core import HOST_RE, MLDSA, _label, alg_of, b64u, public_b64, ub64u

CTX = b"QRB1"
MAX_DAYS = 45  # longest validity a scanner accepts; Korbin signs for 30 days and re-signs weekly
# Pinned registry keys: key id -> "alg:base64url public key". The private key never leaves
# Korbin's signing machine. Rotate by adding a new id here and signing with it.
REGISTRY_KEYS = {
    "korbin-2026": "ml-dsa-87:EYGgQzhQqWa_Z0GqRnkHbmDxh1r9RP5DzGO7JwQlzqCs7gOmy1O7YfEXbbvqc-jSLCJkGxLT4ASadirEU6WLrRJdOra4UZmgalqVzArP5jO-jJ34mKIK60JZkY6ozJy7fdXlPE4wbL_Hvthsti8W_OHdGWuuz8DVUYrnXqlV8AODdVN4zk3BmW7jcHW2tmo7oUi737-TisLqrB_SrCoajbOMwpCeFk4rg5H-MEsVfB9Fb4EfIqbTXpHIbGkNOiz43q1dfbox7YguGxoXvQmtyE8cuXOJhCWuZHCMssHc8tGj9h8YanpC0uC7IDNw30kMGVdsNHdGAa1lABg4gIXDs_FtZ4xUCRSa633RVAYnlI9x9A4xYyl86FXJNyJnxPNCDppCFewXrvx_i_GE1s1FWZnjb_hiJa_dEpYLefeC4yO-34s7lE0g__xmCifhg5NAES-h_yj-BxEvPHffz33YPC7F3L8goKqd18R7k2n2Zm74VYb4RxYN4w2Eyz2nmvb8sul3JFb2wj9ufegmSdj_KdMdkGQ8TnQg35aHxvLjW7lslnImT00cKv8xAUTruYWW3axRhCpzuQbDA_vT7NqxmRfLirIi5LSWnApppusfdSm5GYON2SqphRX_GAGPA4OkjOwj8vHWHbEwO655KmM-9ROcxC3aQqqLdyZ9MH-6oVxRldzMGdXierEQptGENBlfttf2nFGhogcJV9qTN2yAU-823ohNrXZk-T2ID-njmZrwsoethJf-AjdEQjVddG-L4FeO0NNM763BZX3uAv2FqRmesC-RYCP1veFfmel-Wp9C-gXrr28K8keKIk-x6SfpHt4LXIsYu0KI2y1fzrbBEccFXorI22HV9TqxNND-dGzCIy06WRgcF2-KlbTmayHFTfeS1ZrmOonvkHzMOtCA8tEBOnP2x_4907Cq9V0WC8tLgD1klB4LfF4nI2AohSoLfPzZi-6-17I0xb938TXzLUAB-Y2PlZRl7Ijkp8AZk2lflRIVkCsquy6F-mZz6hahQ0DqrUt3RZucAkzLzWf-25dszbFpUWMLI8IEWNEsfOZC23rGeZGNURlJ7S7XDBIGJ9rulmM-n9qc9l4MBcfBMSOntQsTydjfKO0b274fQnACYoWuonitt-IrY6_5lqaHjirk_MC4CpLHgB6fn9Te1x5dhOyiABGyMsrTS32TJfKZ2KvPahsn6N4151WwvG4MJYgq24TnKSrenyIbPZJDSoOaaL8lKaJp2YzJFqqo5xjfR7SdIU41BZhTZ7nH9vkSB5yfORMW0jKuCQegIfpIH48b5aHof9LATkaaEtOkN46jXZQ3hkI-FpFSfQ2DyVhPVmZmJC6C8-rorQF6xsIgr_rPM2Dav373ibKA4WQO2yf7DvUqORVZnD7uun-qeqNkj9eob6MKHr6RATprx-efRtvhV3TwYl7XXKPHmDHDjfWM_X8LPhoRI8zwgMzenJuRB2BPeWKH9vlskKeDV7WXWhRa1vY_YcX31CSZP2P9TkmioOavpJC1MY1ufBG4OTRiRMnuR4UeThzG9k34rvOkvZNxMgBHGmgkmBBytyQRTX2-SUru9ItHG1-sTWb0-3nLFkeJ7SoUW3Ro8H-eJsfmCmNHp3jfgSs8Q5tulJKfcQLecL96X7BMlv75yjjDbaGZf3RvHcig6JiLzccTUTmyvjEN3uQX1iO7DGE0g6xg9F9MgIkj-vwMrjKTGuj7OxzoxtIXSQ9wTfzhoK7Y5XKBj62SFy48tuR6MHy-Whvzv5asZDIuOUueqGeXY_qvIkJy7LITi0C1HmUszfUwISY9c7uVI2eZPGmW8bHuaZjjgOwBJa0q7b-kgA1op4GRfcbq0Em89dpD099jyTnMXC6G1vzCL5-erLfwwK3scgxQ_Jhqoj6P9Fszfcb1gpuBBnVd5iZckJ6yAnGevJ7SQq0t442zrahbnvn7HGkxpKWJHxuM8sG-vuWR40XFJDGehZHAqb0-3GNEk6bzR7WZJOaebjSgv1AvluLv5GAt2ZXaWkgC4jljOmD8kYdtr3l97drjBLmBcHvvJs4LqXtWkoXsX4dhZ_I4M1A0buuIobTBos2-3noQu9QSdsbc8-RiztvEK072_4Z2mSH4JR2322W9mKh4MUsFw7nZTBcY3D9N6NjkYZ2456QvCy90whjrU9U9pN8P6IrqGulKNyGBAJ5EcnBV-QNB8QDJxLx1HD7ALfwlRgrY85xl5x1jMqsbCI20xkr5ammdYhi9DEJSQ8h8mGh6lvXfMxzfken1f4LpFTejXvse3jWFe-W0iPalBHaikMYupqwfcDKAuPBXIz8zNm_GC_Xmi04ViQNHSXao4_9h8Zb7hBi3hJNUhLahyeKhUZiuKxZeJmj52NZFJMPMV2YqPEGaTfPKhIUF-ZYb4AVMiq4QDnQQLee04Dtr8TFhPQY_cC3YIOttFM7t1h85UjUpMU8w0r1IqH4fd9d5mmOf6r-Vpr0XFb_SZS0NC_2hgDRkVtHvC-YkGL0EKRa_eHQLL-QIkwfxdQClhMnNqbgfaX7Mr4uT3C08CTo6e83hxVUqpTM2ypODkP8Yi-WUnzET9txNT_3GVV7HVpA23KjtoYP5WVQAWksYlIsSHVRYbz0R8elbb9RNG_NFh8wmN9m94btlc5xau1EUGi9VVFz-ITlYzlMEZRt4y3F7gJid-Is9ehJxgoL85hO6fq0_RLLaqUdRD_FW_rbqmDYCtgvGFNF0d9O9TsMninNKCsxKhR4Gx61Gkf5zzSo2eo5K4gfiCO2LaXRMJfC2b-HCoDSWBGje89fRceRvenDFv0GuLvM695YoIZcYGWWPSXgnUBj0U1lTvp6EbbEZDgBhl7Q5R-_V41COEMpO0MOgzt4_DIjekcEkf3yC2ZmKGawDPvLAmsrCEVRS2amJvegE_Kwbh-zjRjofomIJ51490GCBG-DL88JHk5MIqFuV_ZsqlEysoevtWCRyuINDIOmu0QUIr9nty3D1ekXQeegsCsaRbY8DkaG-hvSPEuZqt_N97hmEfrMTjZbJm4EGEq7mVN7HRAdCwKSqzXyTC1dfIIPo0FoxfVbiPeljcXLRt2iREV7NXTf5x9U9qd2YFToHl3Il6eUpwZAWauO9dO8lr22g4QwAqpU08s4kcMX0lhoLy1pnyVc_sqEVFfG26vHTnd_Z1oxKlk1pMA-yZNv21L9xlilO7PJtZS33lTJe86MyW1H8Qvr6f7f_tB-W8lHNwZ4DMB9DWtbfigOk-Hwqk8XaAd5kiJgV8fL2Re5zhL_rPYzldGzjC96S4BjGlw0TgUL9DAgwwLK1C9RO7Ve3dA_5fSYMYchLQThwEHFSoKfAq5ApsRAZnsgGOrqOPxb7-Xe_DAtAU8cgRDGnJJ-GV2PrE7208rPFpxxgTrcI44amkDxpYvZapoiiQcMKR2asxIQdbv4r3156DQ_KR2w5ye_0",
    "korbin-2026-b": "ml-dsa-87:bsKTTBaNvXQ0MUIQnybUtO-GLiEadtt6GKi46MiAug7QHN0cq_05IPG6z1IZ13-y1Nu7sJYix9mO76VMvM9Sb8_Ca-TWxWaXkJBLKe6o2dBmmM4tw4YWXCG-7kc3tGSUUT7wZjui2x9QMoDvY08eLYxUsn00r7gY0oBR6HkEHV3r_TOz0aADZanWEwois7ekV26Ua7Hsg7YqYp92vlMKGptlSMKcmZC49-WADxvnpZDQMcd1YWfklICWEjmL-LPCoaDwgYJ0h68lhe8zBjHkBa9wxZtk03N1AjMsdBx_AtFPh83kvOAY2OyDCBsOuiNmhtRJ6KcvwBinZFYA4uYnQncdEVq6o5sByAYqOzIw-xRedlEpFCXBIyVUUBl9DuU4RB8nxtplbCUnjmIRh9QPvftGbTNd68FhtGlmtu32a_SoyQzzVA-EG-OiVv_tiABUrZ0Olg-8DtI5dKP91-MmSwciWJeSixGQClXNdaPw-WR9eBM6WxTxLaa06PQDEdpMhB8Pc6DOVXePQip_41JFEcpE0CeJC5_nBZ3yMwfg4xTstHESL3CmHX_tT_BG1gakYHz1iQZhDdpp2lMk13Y1YfYEty_gZle-q1LXA9_hAnQDs_b_6bp6y-gOMXy5PVQ05kvb0yIE2vuFMipjkNNf95itSuzQ-4W_JvwXsDTTOOTk_Tg6BgntNTn5tzw4-nUL0Oi8-R7oHn3Uk5Mr9MpH8BsW8dyxK54W4Iz3k5bMitVoI7uP617MeEqE9KyZU38hFSctUdiUuo3N766-lIyIQ00TCGVl3uhvGXrrH13wDqR0-RDPuMV9bCSJDwI1YRKU62EdbJlcOjOK5XiA4v6PhiP0b9g2Vi0Q8aABRc2Lmv2UPOWWwI-eHMdnSWxDQsYCKbcw6MIEM_3cYj0erMwyg226LaxD7zh69JVJ45RYvLXNivGO6avdhHv_Pv2JJtZb-gTUDfTvGkjrBj12Qj4zmaeZuMZ4WrpCObKwx2X5ahOmsC0wbQHZvCl40VaYGi9W6XYtuc0kvDO6xznXlP2Pu_tPrMTsKhO-IMBaA9Q4urXCpJNRIdiY0JwwSRqSHsLqp-68Eo8rnIbWjBeN0bGGhEqWxpLY2kITewqu1ttHhp7V_nbiFu9rv-wCrS3XYaLYkK2DJepJzFmiQeOWDCl50VNZYIuLfZxpo5p1JVM1SAoRgv_gYf0la4mnliyk2ZkfjCWPERo6rDsDGZ_c77HdiPkMN3Jw39N0Kp1zm9PluMgol9doZkY0jGGugmtLz0xEwrS3nrbsYofyQaGnHHIm6cs27-FtWfuFLQPQcuf7wjWd7Kt_GzGt42YXCrM4BbIYPYbfTK_yluJ5Bb6ngzL0B0jmcy-DSdb8nTFJOTgyS-3mPsIfT9S-RrcMXS9Sbr9FBJ1PCpGL-vrJMcMaA_4kAollY8QyRnVW0L8yDqA92YqFbPrm8icNf6Ejv61p8NPbkHllBWj2Zqze7L1BMtH7ROVdkrccgzepBuueO4FZnm1pqNTEmbw8mIGYm42WinJYoj2oYRaB-hKP-727nl6QHGi1FPE4F7W5hkfYvmkwQVgpeXM8x8cLd0EorXTSyQftFLSBF559jpzCwO59jYbHowODqqaEeHUkA_uYCSFwJLzUjRITKLMnVtN377jkJwt7DZpWmcxtSGthpelBq2c_OKcC9Z6HS4LuMRGNMLl4Rvm67BNg8yjplQZqKR18iNuOMkU_PHPvUxcQojy7ttbSY6XoQy9C2QT1VX_LQ-vX6k9n2NrzCKt_PsGwztTlJSXz9CMbvjLOruo4ir1LpilCzqeodOsDTZOokxC3J3JcaPUFnHbEjkT24bYPrvMpaIv0qeYKsQapKtTZQAbgDm7nQVy9e2ivYhLgysEHjuLEeknxS3DqQhOG1OQzLqiTjcKF64CJUmOmh3zglPOGTOV8rTArm74oWHtjSwKoDnjdHgG1JHgaHXM99mYZg3oGl8Cm4EnB6plTvgeQWr0wovO-aG45NOn5Z91SOPYP-EwHfwSEObZCn5NKfYxkYGKQlRvBe7FIOjTGbAoaWVmYRWXOtbC-bBELGzG5YMbCN16fAlQy-HZT-yaTxJ6p-X6qOHr2EDuQvyK-LswLTBF41E98x9VHucifR9yWvBNIE-R2vh1KuHPmZT6t9xqBCQWfh7ygLQU6D6T6VmdYCDNmVr8sanvbPhdgv9f1UIEri0yUF-o6FnBWpBAGzsgxvAX22-fpDBnYzxWoh0fjHOwZSevPPH6xF2lGigZAQWqQkUOvyrs9TI-HsJC2cN3rMwImu1NpBVDedLYiAjOkc-9eqRPR9XUC_uX1iYxXfWzPY7nJC8GNR8pJSgbppKheMxDoyRR7zQIwQqyJZbJuceDMp3cF9IcbbqLWpZwQUr8q4w9nxYZquyG5Anw8BzhvtWQqZ93XejAbTURQTVdZYZLESqOCUrmLU88hFkXqIimC7eLwHh6MtGKrqyiXgFxrmZ9IdwEoVV1R04F3-sJ3gVLGMiTweEfNWLJ1Ur9rfo2RmSWz8ssW5nxtYXddPvdOMttGTqsFvN_0lufgh57PW4_5mQ3G9UMIX0-iIPoEX6AZ9fWnJdRLK1AkoSA-tDyj8lfi54Q9-SvnurMQ5HRG-17RIojhrkS6I_E99_njBBkCay9UZsPEmO-PnsPeW1SdccWGoXKG0SCr8kILXKbxw83fPTxVXwUCWd9s6P8W76nV6yPmsK7ekh4Uib_P10isyZOvugPrjHbOSFFEsVLOH7cLmTIpnjX0R52i1ooAfHkfVjbrDCzedlnAhcWZlm1QYtD9KdJ20neodsdPkEX69BcD07FO5-mcKtRZI6DiISNW4hVui2B2SUBfzN-6zd3qY4UmJDrholT9eQbcYnnVcB0Tim3II7MJtaOU7aMyJTvfCttv5PY8SAMClRFmzUg_I8svKS0FEJjRTaxYsmBc_xIfiZjmvsDqwrAlVfTKA9SPhUH7WGqIlnB00MvSGRlCrhEC8Re_ffQx6ZLUCwRzEY6YwrE5YREA5BJwbKF1_E-NbOTowAUHlci28Ki6_r_jWYZW9l0mLXNDBYU8qm_QHNi8bz8F0ljS3BxXjSNla-6U1RmfLS2DFm9_hDf4sZJjlR4vXKeWypiRbTI9xiIB7veBUh2IDaFsBl0-vmiZj23A5svffSQPeo1C6HGACefpuagas7OTW3GTd18C3hKg7CZ1Z5S0goZ4KbyqEeFUCzFKr6AgT_xcgr0kWGDfDJwWoKCY2FzCvf35dF9jjKTn-l700a4fHKSkUn_o7dYYWoWGJxkpzAzdECdFdil71D5MQBwCYxPQ-J6kaCx6HsL6AmjTq9bpKYNbke5omXSJAEVBppvhbaVqgu8dzOYcRo0-DN6dBmEQV7-A0ZM0bhbZTQ1EuabGrDN68b_0VY7_xG5j_mvzmx3PWjw7BPye6DerbwG_-wA8",  # backup key, kept offline on a second machine
}


def sign_registry(brands: dict, key, key_id: str, days: int = 30, now: float | None = None,
                  log: dict | None = None) -> dict:
    if not 0 < days <= MAX_DAYS:
        raise ValueError(f"validity must be 1-{MAX_DAYS} days")
    now = int(now or time.time())
    body = {"issued": now, "expires": now + days * 86400, "brands": brands}
    if log is not None:
        body["log"] = {"size": log["size"], "head": log["head"]}
    payload = json.dumps(body,
                         ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    return {"v": "QRB1", "key": key_id, "payload": payload,
            "sig": b64u(key.sign(payload.encode(), CTX)), "alg": alg_of(key)}


def _whole(x):
    """A whole number of seconds (JSON 1798761600, 1.7987616e9 and 1798761600.0 all count, as in JavaScript)."""
    if type(x) is int:
        return x
    if type(x) is float and x.is_integer():
        return int(x)
    return None


def load_registry(doc, now: float | None = None, keys: dict | None = None) -> dict:
    """The brands of a correctly signed, unexpired registry; raises ValueError otherwise."""
    keys = REGISTRY_KEYS if keys is None else keys
    if not isinstance(doc, dict) or doc.get("v") != "QRB1" or not isinstance(doc.get("payload"), str):
        raise ValueError("not a QR Seal brand registry")
    pinned = keys.get(doc.get("key"))
    if not pinned or ":" not in pinned:
        raise ValueError("registry signed by an unknown key")
    alg, pub = pinned.split(":", 1)
    if alg not in MLDSA:
        raise ValueError("registry key algorithm not supported")
    try:
        MLDSA[alg][1].from_public_bytes(ub64u(pub)).verify(ub64u(doc["sig"]), doc["payload"].encode(), CTX)
    except Exception:
        raise ValueError("registry signature does not verify") from None
    p = json.loads(doc["payload"])
    now = now or time.time()
    issued, expires = _whole(p.get("issued")), _whole(p.get("expires"))
    if issued is None or expires is None:
        raise ValueError("registry dates malformed")
    if expires - issued > MAX_DAYS * 86400:
        raise ValueError("registry validity is too long")
    if not (issued <= now + 300 and now <= expires):
        raise ValueError("registry is expired or not yet valid")
    brands = p.get("brands")
    if not isinstance(brands, dict) or not all(isinstance(v, dict) and isinstance(v.get("name"), str) for v in brands.values()):
        raise ValueError("registry brands malformed")
    return brands


# ---------------------------------------------------------------- public append-only log
# registry/log.jsonl holds one JSON object per line, never rewritten, only appended:
#   {"seq": n, "time": unix, "action": "add"|"rename"|"remove", "domain": d, "name": brand (add/rename),
#    "entity": company id (e.g. "BE0123456789" or "LEI:..."), "evidence": sha256 of the review dossier,
#    "reason": text (remove), "prev": sha256 hex of the previous line's bytes ("0"*64 for the first)}
# Replaying the log gives the brand list. The signed registry names the log's size and head (sha256 of
# the last line), so anyone can check that what scanners trust is exactly what the public log says.
ZERO = "0" * 64
ACTIONS = ("add", "rename", "remove")


def _h(line: bytes) -> str:
    return hashlib.sha256(line).hexdigest()


def replay_log(text: str) -> tuple[dict, dict]:
    """(brands, {"size", "head"}) for a log; raises ValueError if any line breaks the rules."""
    brands: dict = {}
    prev, last_time, seq = ZERO, 0, 0
    for raw in text.encode().split(b"\n"):
        if not raw:
            continue
        try:
            e = json.loads(raw)
        except ValueError:
            raise ValueError(f"log line {seq + 1} is not JSON") from None
        seq += 1
        where = f"log entry {seq}"
        if not isinstance(e, dict) or e.get("seq") != seq:
            raise ValueError(f"{where}: wrong sequence number")
        if e.get("prev") != prev:
            raise ValueError(f"{where}: does not chain to the previous entry")
        if type(e.get("time")) is not int or e["time"] < last_time:
            raise ValueError(f"{where}: time missing or going backwards")
        d, act = e.get("domain"), e.get("action")
        if not isinstance(d, str) or not HOST_RE.match(d) or act not in ACTIONS:
            raise ValueError(f"{where}: bad domain or action")
        if act in ("add", "rename"):
            name = e.get("name")
            try:
                if not isinstance(name, str) or not name.strip():
                    raise ValueError
                _label(name)
            except ValueError:
                raise ValueError(f"{where}: brand name not allowed") from None
            if (act == "add") == (d in brands):
                raise ValueError(f"{where}: {act} on a domain that is {'already' if d in brands else 'not'} listed")
            brands[d] = {"name": name}
        else:
            if d not in brands:
                raise ValueError(f"{where}: remove on a domain that is not listed")
            del brands[d]
        prev, last_time = _h(raw), e["time"]
    return brands, {"size": seq, "head": prev}


def append_log(path, action: str, domain: str, name: str | None = None, entity: str | None = None,
               evidence: str | None = None, reason: str | None = None, now: float | None = None) -> dict:
    """Append one checked entry to the log file and return it."""
    path = Path(path)
    text = path.read_text() if path.exists() else ""
    _, state = replay_log(text)
    e = {"seq": state["size"] + 1, "time": int(now or time.time()), "action": action, "domain": domain.lower()}
    if name is not None: e["name"] = name
    if entity: e["entity"] = entity
    if evidence: e["evidence"] = evidence
    if reason: e["reason"] = reason
    e["prev"] = state["head"]
    line = json.dumps(e, ensure_ascii=False, separators=(",", ":"))
    replay_log(text + line + "\n")  # refuse anything the rules reject
    with path.open("a") as f:
        f.write(line + "\n")
    return e


def audit(log_text: str, doc, now: float | None = None, keys: dict | None = None) -> str:
    """Check that a signed registry is exactly the public log's state. Returns a summary; raises ValueError."""
    brands_log, state = replay_log(log_text)
    p = json.loads(doc["payload"]) if isinstance(doc, dict) and isinstance(doc.get("payload"), str) else {}
    brands = load_registry(doc, now=p.get("issued") if now is None else now, keys=keys)
    if brands != brands_log:
        raise ValueError("signed brand list differs from the public log")
    if p.get("log") != state:
        raise ValueError(f"signed registry points at log {p.get('log')}, the log is at {state}")
    left = (p["expires"] - (time.time() if now is None else now)) / 86400
    return f"{len(brands)} brands, log size {state['size']}, head {state['head'][:16]}, {left:.1f} days of validity left"
