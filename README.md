# LockTriage - rank dependency vulnerabilities by what is actually exploited

**Instead of 500 identical warnings, get two lists that matter: "patch tonight" and "later". Reads `package-lock.json`, `requirements.txt` and `go.sum`, asks OSV.dev, CISA KEV and FIRST EPSS, and shows the exact parent path that pulled each vulnerable package in.**

```bash
python3 locktriage.py .
python3 locktriage.py package-lock.json --export csv
python3 locktriage.py requirements.txt --export json
python3 locktriage.py --offline-demo      # no network, labelled demo data
```

Python 3.8+ standard library only (`urllib.request`). No account, no API key.

## How it decides

| Bucket | Rule |
|---|---|
| **PATCH TONIGHT** | the CVE is in **CISA KEV** (exploited in the wild) **or** EPSS >= 0.5 |
| **NEXT SPRINT** | EPSS >= 0.1 or a HIGH/CRITICAL advisory |
| **LOW NOISE** | everything else - collect, do not page anyone |

For every finding it prints: package@version, advisory ID, CVE, EPSS score, KEV flag, severity, the **parent chain** (`express > body-parser > qs`), the lockfile, and the summary.

## Supported inputs

| File | What is read | Parent path |
|---|---|---|
| `package-lock.json` | v1 nested and v2/v3 `packages` | exact `node_modules` chain |
| `requirements.txt` | pinned `==` lines are checked | direct requirement (no tree in the file) |
| `go.sum` | every module@version, de-duplicated | direct via `go.mod`, otherwise indirect |

Unpinned Python requirements are listed but **not** queried - the tool says so instead of guessing a version.

## Proof from this build

Live run against a one-package lockfile (`lodash@4.17.20`), real OSV + KEV + EPSS:

```
$ python3 locktriage.py ./demo
Parsed 1 package(s) from package-lock.json
Vulnerabilities: 4

NEXT SPRINT (2)
  lodash@4.17.20  npm
    GHSA-35jh-r3h4-6jhm (CVE-2021-23337)  EPSS 0.136  KEV no  severity HIGH
    pulled in by: (root)  (package-lock.json)
    Command Injection in lodash
  lodash@4.17.20  npm
    GHSA-r5fr-rjxr-66jc (CVE-2026-4800)  EPSS 0.014  KEV no  severity HIGH
...
LOW NOISE (2)
  lodash@4.17.20  npm
    GHSA-29mw-wpgm-hmr9 (CVE-2020-28500)  EPSS 0.047  KEV no  severity MODERATE
```

`--offline-demo` produces one finding per bucket (including a KEV one) without any network.

**11/11 unit tests pass** (`python3 -m unittest discover -s tests -v`): v1 and v3 lockfiles, parent chains, pinned/unpinned requirements, go.sum de-duplication, the three classification bands, KEV precedence, CSV export, demo buckets and exit codes.

## Exit codes

- `0` - no PATCH TONIGHT finding (or `--no-fail`)
- `1` - at least one PATCH TONIGHT (drop it in CI)
- `2` - no supported lockfile / bad path

## What's in the ZIP

`locktriage.py` (single file, stdlib only), the 11-test suite, README and MIT LICENSE.

## Requirements

Python 3.8+ standard library only. Network access for OSV/KEV/EPSS; `--offline-demo` works fully offline.

## Honest scope

- It reports **known** vulnerabilities from public databases - absence of a finding is not proof of safety.
- `--max-packages` (default 80) caps the run; raise it deliberately.
- `requirements.txt` has no dependency tree, and `go.sum` has no graph: parent paths there are honest best-effort labels.
- KEV and EPSS are downloaded on every run (no hidden cache). If a source is down, the tool warns and keeps the other signals.
- No auto-fix: choosing the upgrade is yours.

---

# العربية - LockTriage

**بدل 500 تحذير متطابق، قائمتان فقط: «رقعها الليلة» و«أجّلها لاحقاً».** يقرأ `package-lock.json` و`requirements.txt` و`go.sum`، ويسأل OSV.dev وقائمة CISA KEV ومقياس FIRST EPSS، ويعرض **مسار الحزمة الأب** التي جلبت الحزمة المصابة.

- **PATCH TONIGHT:** الثغرة في CISA KEV (مستغلة فعلياً) أو EPSS ≥ 0.5.
- **NEXT SPRINT:** EPSS ≥ 0.1 أو إشعار بدرجة HIGH/CRITICAL.
- **LOW NOISE:** الباقي — يُجمع ولا يُستنفر له أحد.
- مخرجات Terminal واضحة + `--export json/csv` + `--offline-demo` بلا شبكة.
- رمز الخروج `1` عند وجود PATCH TONIGHT ليعمل في CI، و`--no-fail` لتعطيله.
- **11/11 اختباراً ناجحاً** · Python 3.8+ والمكتبة المعيارية فقط · بلا حساب وبلا مفتاح API.
- **النطاق بصدق:** ثغرات *معروفة* فقط من قواعد بيانات عامة؛ غياب النتيجة ليس دليل أمان. `requirements.txt` و`go.sum` لا يحملان شجرة اعتماد كاملة فالمسار الأب فيهما وصفي بصدق. لا إصلاح تلقائي.

---

**Support:** bug fixes free for one year - 📧 baranavisat@gmail.com · ☎️ / WhatsApp +90 531 326 37 22 · wa.me/905313263722
BTC: bc1q8dhtdrndxsl70e97t8grydfe6pjue37zrhzf6c · USDT-TRC20: TLWdTjqqogkXNEXGiPWsGdjFP6ioycxeWW

**License:** MIT © 2026 Baran Avisat - free to use, modify and redistribute with the copyright notice kept.

**Tags:** security, dependencies, vulnerability, sbom, osv, kev, epss, supply-chain, python, cli, ci, npm, go, pip
