# دليل المطوّر — SMRecon

الملف ده ليك انت بس، مش جزء من الأداة. فيه شرح كل ملف، كل متغير في `.env`، وإزاي تزوّد حاجة جديدة من غير ما تكسر الباقي.

---

## 1) شكل الفولدر

```
SMRecon/
├── smrecon.py              نقطة التشغيل: بيقرأ الإعدادات، بيمشي المراحل بالترتيب، بيطبع على الشاشة
├── .env                    الإعدادات اللي بتتغير (مش بيترفع على GitHub)
├── .env.example            نسخة نضيفة من الإعدادات لللي هيستعمل الأداة أول مرة
├── .gitignore              بيمنع .env والتقارير إنها تترفع
├── LICENSE                 رخصة MIT باسمك
├── README.md               الشرح اللي الناس بتقراه على GitHub
├── DEVELOPER_GUIDE.md      الملف ده
├── modules/
│   ├── config.py           بيقرأ .env ويحوّل القيم لنوعها (رقم، قايمة، مسار)
│   ├── console.py          الألوان والجداول والخطوات على الشاشة
│   ├── scope.py            بيقرا ملف التفويض ويقرر مين جوه النطاق ومين برّه
│   ├── limiter.py          حاكم المعدل: طلبات/ثانية + طلب واحد لكل host + تأخير
│   ├── dnsclient.py        عميل DNS مكتوب من الصفر (بيبني الباكيت ويفكّه)
│   ├── subdomains.py       المصادر الـ passive + الـ wordlist + كشف wildcard DNS
│   ├── probe.py            HTTP + TLS + security headers + بصمة التقنيات
│   ├── ports.py            فحص البورتات + الـ banner
│   ├── takeover.py         مقارنة الـ CNAME ببصمات الخدمات المشهورة
│   ├── scoring.py          تحويل الملاحظات لدرجة خطر + دمج المتكرر
│   ├── report.py           كتابة JSON و HTML
│   └── pdfreport.py        كاتب PDF مكتوب من الصفر (مفيش مكتبة)
├── wordlists/
│   └── subdomains.txt      175 اسم شائع للـ subdomains
├── assets/                 السكرين شوتس اللي في الـ README
└── output/                 التقارير اللي بتتولد (مش بيترفع)
```

فكرة التقسيم: كل ملف بيعمل حاجة واحدة بس. `smrecon.py` هو اللي بيربطهم، ولو عايز تغيّر حاجة في مرحلة معينة بتفتح ملفها هي بس.

---

## 2) الأداة بتمشي إزاي خطوة بخطوة

1. **`smrecon.py`** بيقرأ `.env` عن طريق `config.py`، وبياخد التارجت من `-t` أو من `TARGET`.
2. **`scope.py`** بيقرا `scope.txt` ويشوف التارجت جوه `in-scope:` ولا لأ، و`out-of-scope:` بيكسب دايمًا. لو الملف ناقص أو التارجت برّه، الأداة بتقف فورًا قبل أي اتصال بالشبكة. و`limiter.py` بيتظبط في نفس اللحظة، فكل طلب بعد كده بيعدي على الحاكم.
3. **`dnsclient.py`** بيسأل سيرفرات الـ DNS اللي في `.env` ويجيب A, AAAA, CNAME, NS, MX, TXT, SOA.
4. **`subdomains.py`** بيعمل حاجتين:
   - بيسأل مصادر الـ **passive** (شهادات SSL المسجلة، يعني أسماء ظهرت للعلن).
   - بيسأل wordlist (كل اسم + الدومين) ويعرف مين فيهم ليه IP.
   - **قبل الـ wordlist** بيعمل كشف **wildcard**: بيسأل عن اسم عشوائي زي `smrecon-a1b2c3.domain`. لو ردّ بـ IP، معناها إن أي اسم تحت الدومين بيرد — يعني الـ wordlist ملوش أي قيمة، فالأداة بتقفله وتقول كده في التقرير. من غير الحكاية دي الأداة كانت هتقول 175 subdomain وهمي.
5. **`probe.py`** بيفتح HTTPS وبعدها HTTP، ويجيب الحالة والعنوان والسيرفر، ويقرأ شهادة الـ TLS (المُصدر، الصلاحية، البروتوكول)، ويقارن الـ headers بقايمة الـ security headers المطلوبة، ويطلع ملاحظة لكل واحد ناقص.
6. **`ports.py`** بيفتح TCP على كل بورت في `PORTS` بـ threads، ولو اتفتح بياخد أول رد من السيرفر (**banner**) — الـ banner ده بيقول لك السيرفر نوعه إيه.
7. **`takeover.py`** بيمشي ورا الـ CNAME لآخره، ولو آخر محطة خدمة معروفة (GitHub Pages, S3, Heroku, Vercel, Netlify, Azure, Shopify...) بيتأكد: الاسم لسه متسجل عندها ولا الخدمة بترد بصفحة "الاسم ده مش موجود"؟ التانية معناها إن أي حد يقدر ياخد الاسم.
8. **`scoring.py`** بيدمج الملاحظات المتكررة (نفس الملاحظة على كذا host تبقى ملاحظة واحدة)، وبعدها بيحسب الدرجة.
9. **`report.py`** بيكتب JSON بالبيانات كلها، و HTML منسّق جاهز للعرض.
10. **`pdfreport.py`** بيرسم نفس المحتوى PDF: خلفية غامقة، كروت للملاحظات، جداول، وترقيم صفحات. بيبني ملف PDF بنفسه (كائنات + xref) ويستخدم خطوط PDF الأساسية Helvetica و Courier عشان مفيش خطوط تتحمّل مع الملف.

---

## 3) كل متغير في `.env`

| المتغير | معناه | القيمة الافتراضية |
| --- | --- | --- |
| `TARGET` | التارجت الافتراضي لو مش بتبعته بـ `-t` | `example.com` |
| `SCOPE_FILE` | ملف التفويض: مين مسموح ومين ممنوع. الأداة مش بتشتغل من غيره | `scope.txt` |
| `RATE_LIMIT` | أقصى عدد طلبات في الثانية على مستوى التشغيل كله | `15` |
| `HOST_CONCURRENCY` | كام طلب في نفس الوقت لنفس الـ host | `1` |
| `HOST_DELAY` | ثواني بين كل طلب والتاني لنفس الـ host | `0.15` |
| `SLOW_FACTOR` | اللي `--slow` بيقسم عليه المعدل ويضاعف بيه التأخير | `4` |
| `THREADS` | عدد العمليات المتوازية (DNS والـ ports) | `12` |
| `TIMEOUT` | أقصى وقت لطلب HTTP أو DNS بالثواني | `6` |
| `PORT_TIMEOUT` | أقصى وقت لمحاولة فتح بورت واحد | `1.5` |
| `MAX_BODY_BYTES` | أقصى حجم HTML بيقراه عشان يجيب العنوان والتقنيات | `200000` |
| `MAX_REDIRECTS` | أقصى عدد تحويلات يتبعها | `5` |
| `MAX_PROBE_HOSTS` | أقصى عدد hosts بيتفحص في مرحلة الـ HTTP | `25` |
| `USER_AGENT` | الاسم اللي الأداة بتعرّف بيه نفسها في الطلبات | `SMRecon/2.3.0 (+authorized-testing)` |
| `DNS_SERVERS` | سيرفرات DNS، مفصولة بفاصلة | `1.1.1.1,8.8.8.8` |
| `PASSIVE_SOURCES` | مصادر الـ passive: `crt.sh`, `certspotter`, `hackertarget` | التلاتة |
| `WORDLIST` | مسار قايمة الأسماء | `wordlists/subdomains.txt` |
| `PORTS` | البورتات اللي بتتفحص | 20 بورت مشهور |
| `OUTPUT_DIR` | فولدر التقارير | `output` |

ممكن كمان تحط أي قيمة منهم كـ environment variable في النظام، وهي بتغلب اللي في `.env`.

---

## 4) إزاي تزوّد حاجة

**مصدر passive جديد:**
1. افتح `modules/subdomains.py`.
2. اعمل دالة بتاخد `(domain, timeout, user_agent)` وبترجع `set` أسماء.
3. ضيفها في قاموس `SOURCES` باسم زي `"mysource"`.
4. ضيف الاسم ده في `PASSIVE_SOURCES` في `.env`.

**بصمة takeover جديدة:**
افتح `modules/takeover.py` وضيف في `FINGERPRINTS` قاموس فيه `service` و `cnames` (نهايات الـ CNAME) و `signatures` (نص بيظهر في صفحة الخدمة لما الاسم يكون مش متسجل عندها).

**بورت جديد أو ملاحظة header جديدة:**
- البورتات: من `.env` على طول، مفيش كود.
- الهيدرز: `SECURITY_HEADERS` في `modules/probe.py`.

**تغيير الأوزان أو الدرجات:**
`WEIGHTS` في `modules/scoring.py`. الدرجة بتتقفل عند 100.

---

## 5) إزاي تقرا التقرير

- **JSON**: كل حاجة خام — مفيد لو عايز تعمل سكربت على النتايج.
- **PDF**: نفس محتوى الـ HTML بالظبط (الملخص، الملاحظات، الجداول، بيانات التشغيل) في صفحات A4، جاهز يتبعت لحد أو يتحط في بورتفوليو.
- **HTML**: الملخص فوق (درجة الخطر + عدد الملاحظات)، بعده الملاحظات مرتبة من الأخطر، وبعدها جداول الـ hosts والبورتات والـ subdomains والـ takeover والـ DNS.
- كل ملاحظة ليها `severity`: `critical` / `high` / `medium` / `low` / `info`، ومعاها الدليل (الطلب اللي أثبتها).

---

## 6) حدود الأداة (عن قصد)

- مش بتعمل **exploitation** ولا بتنفّذ هجوم، بتجمع وتقيّم بس.
- مفيش **brute force** على تسجيل الدخول، ومفيش **password guessing**.
- الـ port scan **TCP connect** عادي، مش SYN خفي — يعني مش محتاج صلاحيات root، وباين في اللوجز (وده الصح في الاختبار المسموح).
- الـ takeover بتقول لك "الاسم ده ممكن يتاخد" ومش بتاخده.
- مفيش زحف على الموقع كله، بتقرا الصفحة الرئيسية بس.

---

## 7) مشاكل متوقعة

| المشكلة | السبب والحل |
| --- | --- |
| `crt.sh` بيقول unavailable | crt.sh نفسه بيقع كتير (502 أو timeout). الأداة بتكمل بالمصادر التانية عادي |
| `no real subdomain outside the wildcard` | الدومين عليه wildcard DNS، فكل الأسماء بترد. ده طبيعي على استضافات زي Vercel |
| الألوان مش ظاهرة على Windows | استخدم `--color always`، أو شغّلها في Windows Terminal |
| `... is not in the authorized scope` | ضيف الاسم تحت `in-scope:` في `scope.txt` — ده الحاجز الأخلاقي، مش عطل |
| `scope file not found` | `cp scope.txt.example scope.txt` واكتب الأسماء المسموحة |
| البورتات كلها مقفولة | طبيعي على استضافة مشتركة، الخدمة بتشتغل على 80/443 بس |

---

## 8) قبل ما ترفع على GitHub

`.gitignore` بيمنع `.env` والتقارير. اتأكد إن `.env` مش موجود في الـ commit، وإن `.env.example` هو اللي مرفوع. وبعدين:

```bash
git init
git add .
git commit -m "SMRecon: authorized recon tool"
git branch -M main
git remote add origin https://github.com/MohamedAbuAl-Saud/SMRecon.git
git push -u origin main
```

---

## 9) صورة الغلاف (brand)

الغلاف مش مرسوم في برنامج تصميم، هو **SVG** مكتوب بالإيد — يعني تعدّله بأي محرر نصوص أو تفتحه في Inkscape أو Figma.

```
brand/
├── banner.svg      البانر العريض 1280x640 (هيدر الريبو)
├── square.svg      المربع 1080x1080 (تيليجرام / سوشيال)
├── avatar.svg      الأيقونة المربعة 512x512 (صورة الريبو / تيليجرام)
└── render.py       بيحوّل الـ SVG لـ PNG بمقاس 2x
```

الألوان والتاجلاين والاسم كلهم جوه الـ SVG نفسه. بعد أي تعديل:

```bash
python3 brand/render.py
```

بيطلع `assets/cover.png` بمقاس 2560x1280، و `assets/square.png` بمقاس 2160x2160، و `assets/avatar.png` بمقاس 1024x1024 (كلهم دقة 2x للشاشات الحديثة). لو عايز دقة 1x: `python3 brand/render.py 1`. ولو الـ Chrome مش في الـ PATH: `CHROME=/path/to/chrome python3 brand/render.py`.

الـ `cover.png` مربوط في أول الـ README، فأي تعديل في `banner.svg` بيظهر في الريبو بعد ما تشغّل `render.py` وترفع الصورة الجديدة.

---

## 10) شاشة البداية (splash) والـ PDF من جوه

**شاشة البداية** في `modules/console.py`:
- `ART` هو الاسم بحروف بلوك (Unicode)، و `ART_ASCII` نسخة ASCII، و `ART_COMPACT` نسخة صغيرة.
- الأداة بتختار لوحدها: لو الترمنال 70 عمود أو أكتر والترميز بيقبل البلوكات → `ART`؛ من 48 لـ 69 عمود → `ART_ASCII`؛ أقل من كده → `ART_COMPACT`.
- `supports_unicode()` بيجرّب يرمّز الحروف فعليًا بنفس ترميز الترمنال، فمفيش كراش ولا رموز غريبة على ويندوز القديم.
- الفاصل بين اسمك والرخصة بيتحول من `·` لـ `-` لو الترميز ميقبلش.
- كل ده طباعة نص عادية، مفيش أي تأخير في البداية.

**الـ PDF** في `modules/pdfreport.py`:
- `PAGE_WIDTH` و `PAGE_HEIGHT` مقاس A4 بالنقط، و `MARGIN` الهامش.
- `COLORS` كل ألوان التقرير، و `FONTS` الخطوط الأربعة (Helvetica عادي وعريض، Courier عادي وعريض).
- `Document` هي طبقة الرسم: `rect` و `box` و `line` و `text`، و `serialize` بيبني الملف النهائي.
- `Report` هي طبقة التنسيق: `header` و `risk_panel` و `facts` و `findings` و `table_section`، و `ensure` بتبدأ صفحة جديدة لما المساحة تخلص، و `finalize` بيكتب الفوتر وترقيم الصفحات بعد ما عدد الصفحات يبقى معروف.
- لو عايز تضيف قسم جديد: اعمل دالة بترسم على `self.y` وبتنقص منه، و ناديها في `build` بالترتيب اللي تحبه.

---

## 11) قواعد v2.1: CVSS، CVE، TLS، والنطاق

### CVSS 3.1 (`modules/cvss.py`)
`score(vector)` بيطبّق معادلة الـ spec: ISS → Impact → Exploitability → Base، مع الـ Roundup (تقريب لأعلى لخانة عشرية واحدة). مفيش أي رقم مكتوب بالإيد في أي ملاحظة: كل ملاحظة بتديك **vector**، والـ score والـ rating بيتحسبوا منه.

الـ CVSS **منفصل** عن تصنيف الأداة:
- `cvss`, `cvss_vector`, `cvss_rating` = المعيار.
- `severity` = تصنيف الأداة الداخلي (بيستخدم للترتيب والدرجة الكلية).
- `confidence` = `confirmed` / `potential`.

لو ملاحظة مالهاش vector منطقي، الحقول دي بتبقى `null` والتقرير بيكتب **not scored** — مش بيخترع رقم.

### CVE / CPE (`modules/cve.py`)
1. بنبني `cpe:2.3:a:*:<product>:<version>:*:*:*:*:*:*:*`.
2. بنسأل الـ cache الأول (`data/cve-cache.json`).
3. لو مش موجود، بنسأل NVD API 2.0 بمهلة قصيرة.
4. بنفلتر بـ `versionStartIncluding` و `versionStartExcluding` و `versionEndIncluding` و `versionEndExcluding` من `configurations[].nodes[].cpeMatch[]`.
5. أي نتيجة بتتكتب **Potential CVE match** بـ `confidence="potential"`، وبتتحط في قسم Potential في التقرير.

لو NVD مش متاح: الاستعلام بيرجع `source="unavailable"`، والملاحظة بتتسجل في **Not Verified** بدل ما الأداة تفشل أو تعلّق.

### تقييم TLS (`modules/tlsaudit.py` + `docs/TLS-GRADING.md`)
- `configuration` = 6 قواعد، كل واحدة نقطة، والدرجة من A+ لـ F.
- `certificate` = 3 قواعد، درجة منفصلة.
- كل قاعدة ليها `result` و `points` وسبب، والتقرير بيعرضهم كلهم.
- مفيش أي ادعاء إنها درجة SSL Labs.

### النطاق (`modules/net.py`)
- `Pinner.pin(host, addresses)` بيحول الاسم لعناوين ويتأكد إنها مش private/loopback/link-local/reserved/multicast (IPv4 و IPv6).
- `Pinner.connect(host, port, timeout)` بيوصل بالعنوان المثبت بس، وبيرمي `ScopeViolation` لو الاسم بقى بيشاور على عنوان تاني.
- `Pinner.verify()` بيتنادى مع كل اتصال، فـ DNS rebinding مبيشتغلش.
- الـ redirects بتتحقق بـ `probe.redirect_allowed(host, target)`: أي اسم مختلف = توقف.
- `ALLOW_PRIVATE_TARGETS=true` في `.env` بيفتح العناوين الخاصة للاب المحلي بس.

### اختبارات القبول
```bash
python3 tests/lab_server.py 9080 &
python3 tests/acceptance.py
```
22 اختبار: CVSS، CVE، قواعد TLS، DNS rebinding، العناوين الخاصة، redirect خارج النطاق، ملف التفويض وأسبقية الـ out-of-scope، رفض تارجت برّا الملف بصفر طلبات، الكاب على 8 طلبات/ثانية، طلب واحد لكل host، الكاب جوه فحص البورتات، بلوك التفويض في التقرير، وتطابق النتايج بين JSON و HTML و PDF.

---

## 12) الواجهة التفاعلية (`modules/session.py`)

`Session` بتاخد نفس `settings` dict اللي `settings_from(args, config)` بترجعه، فمفيش أي منطق مكرر:

- `FIELDS` هي قايمة عناصر القايمة (رقم، مفتاح، اسم معروض). أي إعداد جديد يتضاف هنا وفي `values()` و`change()`.
- `change(field)` بتعدّل `self.settings` بس، و`draw()` بترسم من نفس الـ dict، فاللي بيتغير في القايمة هو اللي بيروح للفحص.
- `scan()` بتنادي `run_scan(self.settings, console)` من `smrecon` — نفس الدالة اللي الـ CLI بيستخدمها، فحماية النطاق والـ pinning بيتطبقوا زي ما هما.
- `Ctrl+C` حوالين `run_scan` بيتمسك ويرجع للقايمة.
- لو عرض الشاشة أقل من 60 عمود، `run()` بيطبع سطر بسيط بدل حروف البلوك.

الـ help في القايمة (`12`) بيطبع `parser.format_help()` نفسه، فأي flag جديد بيظهر في المكانين أوتوماتيك.

---

## 13) v2.3: ملف التفويض وحاكم المعدل

### `modules/scope.py`

| الحاجة | مكانها |
| --- | --- |
| شكل الملف (الأقسام والوايلدكارد) | `scope.txt.example` |
| قراءة الملف والتحقق منه | `load(path)` |
| قاعدة واحدة (اسم أو وايلدكارد أو IP) | `class Rule` و `Rule.matches(host)` |
| قرار "مسموح ولا لأ" | `Scope.allows(host)` — بيبص على `out_of_scope` الأول |
| اللي بيتكتب في التقرير | `Scope.describe()` |

القواعد: الاسم العادي بيغطي نفسه وكل اللي تحته، `*.name` بيغطي الـ subdomains بس، والـ out-of-scope بيتغلب على أي قاعدة تانية. `smrecon.py` بينادي `load` و `check` قبل أي حاجة، وبيعمل `authorized_host(name, source)` على كل اسم بيرجع من الاستطلاع — اللي برّه بيتسجل في `authorization.out_of_scope_skipped` وما بيتلمسش.

### `modules/limiter.py`

`Governor(rps, concurrency, delay)` فيه `slot(host)` بتستخدم كـ context manager:

```python
with limiter.GOVERNOR.slot(host):
    ...
```

جواه حاجتين: `_global_wait()` بتمشي على جدول زمني واحد للتشغيل كله (فالمعدل متوسطه مظبوط مهما كان عدد الـ threads)، و`Semaphore(concurrency)` لكل host مع `delay` بين كل طلب والتاني.

**لو ضفت مسار شبكة جديد** (اتصال TCP أو UDP لهدف): لفه في `slot(host)` أو عدّي على `net.PINNER.connect` — ده أهم نقطة، لأنها بتغطي كل الاتصالات TCP. أي اتصال برّه النقطتين دي معناه طلب مش محسوب، والاختبار `the same cap holds inside the port scan` هو اللي بيمسك الحالة دي.

`limiter.configure(rps, concurrency, delay)` بتستبدل الحاكم العام، و`GOVERNOR.summary()` بيرجع المعدل والطلبات لكل host — ده اللي بيتكتب في `authorization.requests` في التقرير.
