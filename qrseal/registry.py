"""Signed brand registry: the list behind the green "Verified: <brand>" verdict.

A registry file is {"v": "QRB1", "key": <key id>, "payload": <JSON text>, "sig": <base64url>}.
The payload is {"issued": unix, "expires": unix, "brands": {domain: {"name": str}}}.
The signature is ML-DSA (FIPS 204, context "QRB1") over the UTF-8 bytes of the payload text, so no
JSON canonicalisation is needed. Scanners pin the registry public keys below and show no brand at
all if the file is missing, unsigned, signed by an unknown key, tampered with or expired.
"""
from __future__ import annotations

import json
import time

from .core import MLDSA, alg_of, b64u, public_b64, ub64u

CTX = b"QRB1"
# Pinned registry keys: key id -> "alg:base64url public key". The private key never leaves
# Korbin's signing machine. Rotate by adding a new id here and signing with it.
REGISTRY_KEYS = {
    "korbin-2026": "ml-dsa-87:EYGgQzhQqWa_Z0GqRnkHbmDxh1r9RP5DzGO7JwQlzqCs7gOmy1O7YfEXbbvqc-jSLCJkGxLT4ASadirEU6WLrRJdOra4UZmgalqVzArP5jO-jJ34mKIK60JZkY6ozJy7fdXlPE4wbL_Hvthsti8W_OHdGWuuz8DVUYrnXqlV8AODdVN4zk3BmW7jcHW2tmo7oUi737-TisLqrB_SrCoajbOMwpCeFk4rg5H-MEsVfB9Fb4EfIqbTXpHIbGkNOiz43q1dfbox7YguGxoXvQmtyE8cuXOJhCWuZHCMssHc8tGj9h8YanpC0uC7IDNw30kMGVdsNHdGAa1lABg4gIXDs_FtZ4xUCRSa633RVAYnlI9x9A4xYyl86FXJNyJnxPNCDppCFewXrvx_i_GE1s1FWZnjb_hiJa_dEpYLefeC4yO-34s7lE0g__xmCifhg5NAES-h_yj-BxEvPHffz33YPC7F3L8goKqd18R7k2n2Zm74VYb4RxYN4w2Eyz2nmvb8sul3JFb2wj9ufegmSdj_KdMdkGQ8TnQg35aHxvLjW7lslnImT00cKv8xAUTruYWW3axRhCpzuQbDA_vT7NqxmRfLirIi5LSWnApppusfdSm5GYON2SqphRX_GAGPA4OkjOwj8vHWHbEwO655KmM-9ROcxC3aQqqLdyZ9MH-6oVxRldzMGdXierEQptGENBlfttf2nFGhogcJV9qTN2yAU-823ohNrXZk-T2ID-njmZrwsoethJf-AjdEQjVddG-L4FeO0NNM763BZX3uAv2FqRmesC-RYCP1veFfmel-Wp9C-gXrr28K8keKIk-x6SfpHt4LXIsYu0KI2y1fzrbBEccFXorI22HV9TqxNND-dGzCIy06WRgcF2-KlbTmayHFTfeS1ZrmOonvkHzMOtCA8tEBOnP2x_4907Cq9V0WC8tLgD1klB4LfF4nI2AohSoLfPzZi-6-17I0xb938TXzLUAB-Y2PlZRl7Ijkp8AZk2lflRIVkCsquy6F-mZz6hahQ0DqrUt3RZucAkzLzWf-25dszbFpUWMLI8IEWNEsfOZC23rGeZGNURlJ7S7XDBIGJ9rulmM-n9qc9l4MBcfBMSOntQsTydjfKO0b274fQnACYoWuonitt-IrY6_5lqaHjirk_MC4CpLHgB6fn9Te1x5dhOyiABGyMsrTS32TJfKZ2KvPahsn6N4151WwvG4MJYgq24TnKSrenyIbPZJDSoOaaL8lKaJp2YzJFqqo5xjfR7SdIU41BZhTZ7nH9vkSB5yfORMW0jKuCQegIfpIH48b5aHof9LATkaaEtOkN46jXZQ3hkI-FpFSfQ2DyVhPVmZmJC6C8-rorQF6xsIgr_rPM2Dav373ibKA4WQO2yf7DvUqORVZnD7uun-qeqNkj9eob6MKHr6RATprx-efRtvhV3TwYl7XXKPHmDHDjfWM_X8LPhoRI8zwgMzenJuRB2BPeWKH9vlskKeDV7WXWhRa1vY_YcX31CSZP2P9TkmioOavpJC1MY1ufBG4OTRiRMnuR4UeThzG9k34rvOkvZNxMgBHGmgkmBBytyQRTX2-SUru9ItHG1-sTWb0-3nLFkeJ7SoUW3Ro8H-eJsfmCmNHp3jfgSs8Q5tulJKfcQLecL96X7BMlv75yjjDbaGZf3RvHcig6JiLzccTUTmyvjEN3uQX1iO7DGE0g6xg9F9MgIkj-vwMrjKTGuj7OxzoxtIXSQ9wTfzhoK7Y5XKBj62SFy48tuR6MHy-Whvzv5asZDIuOUueqGeXY_qvIkJy7LITi0C1HmUszfUwISY9c7uVI2eZPGmW8bHuaZjjgOwBJa0q7b-kgA1op4GRfcbq0Em89dpD099jyTnMXC6G1vzCL5-erLfwwK3scgxQ_Jhqoj6P9Fszfcb1gpuBBnVd5iZckJ6yAnGevJ7SQq0t442zrahbnvn7HGkxpKWJHxuM8sG-vuWR40XFJDGehZHAqb0-3GNEk6bzR7WZJOaebjSgv1AvluLv5GAt2ZXaWkgC4jljOmD8kYdtr3l97drjBLmBcHvvJs4LqXtWkoXsX4dhZ_I4M1A0buuIobTBos2-3noQu9QSdsbc8-RiztvEK072_4Z2mSH4JR2322W9mKh4MUsFw7nZTBcY3D9N6NjkYZ2456QvCy90whjrU9U9pN8P6IrqGulKNyGBAJ5EcnBV-QNB8QDJxLx1HD7ALfwlRgrY85xl5x1jMqsbCI20xkr5ammdYhi9DEJSQ8h8mGh6lvXfMxzfken1f4LpFTejXvse3jWFe-W0iPalBHaikMYupqwfcDKAuPBXIz8zNm_GC_Xmi04ViQNHSXao4_9h8Zb7hBi3hJNUhLahyeKhUZiuKxZeJmj52NZFJMPMV2YqPEGaTfPKhIUF-ZYb4AVMiq4QDnQQLee04Dtr8TFhPQY_cC3YIOttFM7t1h85UjUpMU8w0r1IqH4fd9d5mmOf6r-Vpr0XFb_SZS0NC_2hgDRkVtHvC-YkGL0EKRa_eHQLL-QIkwfxdQClhMnNqbgfaX7Mr4uT3C08CTo6e83hxVUqpTM2ypODkP8Yi-WUnzET9txNT_3GVV7HVpA23KjtoYP5WVQAWksYlIsSHVRYbz0R8elbb9RNG_NFh8wmN9m94btlc5xau1EUGi9VVFz-ITlYzlMEZRt4y3F7gJid-Is9ehJxgoL85hO6fq0_RLLaqUdRD_FW_rbqmDYCtgvGFNF0d9O9TsMninNKCsxKhR4Gx61Gkf5zzSo2eo5K4gfiCO2LaXRMJfC2b-HCoDSWBGje89fRceRvenDFv0GuLvM695YoIZcYGWWPSXgnUBj0U1lTvp6EbbEZDgBhl7Q5R-_V41COEMpO0MOgzt4_DIjekcEkf3yC2ZmKGawDPvLAmsrCEVRS2amJvegE_Kwbh-zjRjofomIJ51490GCBG-DL88JHk5MIqFuV_ZsqlEysoevtWCRyuINDIOmu0QUIr9nty3D1ekXQeegsCsaRbY8DkaG-hvSPEuZqt_N97hmEfrMTjZbJm4EGEq7mVN7HRAdCwKSqzXyTC1dfIIPo0FoxfVbiPeljcXLRt2iREV7NXTf5x9U9qd2YFToHl3Il6eUpwZAWauO9dO8lr22g4QwAqpU08s4kcMX0lhoLy1pnyVc_sqEVFfG26vHTnd_Z1oxKlk1pMA-yZNv21L9xlilO7PJtZS33lTJe86MyW1H8Qvr6f7f_tB-W8lHNwZ4DMB9DWtbfigOk-Hwqk8XaAd5kiJgV8fL2Re5zhL_rPYzldGzjC96S4BjGlw0TgUL9DAgwwLK1C9RO7Ve3dA_5fSYMYchLQThwEHFSoKfAq5ApsRAZnsgGOrqOPxb7-Xe_DAtAU8cgRDGnJJ-GV2PrE7208rPFpxxgTrcI44amkDxpYvZapoiiQcMKR2asxIQdbv4r3156DQ_KR2w5ye_0",
}


def sign_registry(brands: dict, key, key_id: str, days: int = 365, now: float | None = None) -> dict:
    now = int(now or time.time())
    payload = json.dumps({"issued": now, "expires": now + days * 86400, "brands": brands},
                         ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    return {"v": "QRB1", "key": key_id, "payload": payload,
            "sig": b64u(key.sign(payload.encode(), CTX)), "alg": alg_of(key)}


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
    if not (p.get("issued", 0) <= now + 300 and now <= p.get("expires", 0)):
        raise ValueError("registry is expired or not yet valid")
    brands = p.get("brands")
    if not isinstance(brands, dict) or not all(isinstance(v, dict) and isinstance(v.get("name"), str) for v in brands.values()):
        raise ValueError("registry brands malformed")
    return brands
