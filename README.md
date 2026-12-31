![SMRecon](assets/cover.png)

# SMRecon

أداة **Recon** (استطلاع) كاملة، مكتوبة بـ **Python** من غير أي مكتبات خارجية. بتشتغل على أي جهاز فيه Python 3.8 أو أحدث، من غير `pip install` ولا حاجة — حتى من موبايلك في Termux.

من غير أي أوامر، `python smrecon.py` بيفتح **واجهة ترمينال تفاعلية**: قائمة مرقّمة فيها كل إعداد (التارجت، البورتات، الـ subdomains، الويب، السحابة، الـ threads، الوقت، الـ DNS، مكان التقارير)، بتغيّر أي حاجة برقم والقايمة بترسم تاني، وتختار **11** يشتغل الفحص ويرجعك بنتايج ومسارات التقرير. و`--help` بيشرح كل flag بأقسامه، و`--version` بيطبع النسخة.

الفحص نفسه بيمشي على **7 مراحل**: تثبيت النطاق على عنوان معتمد (IP pinning)، DNS كامل مع محاولة zone transfer، subdomains من شهادات الـ Certificate Transparency، فحص بورتات مع **service و version detection**، تحليل TLS، سطح الويب (headers، كوكيز، methods، مسارات حساسة، CORS، redirect)، ثم takeover و S3 وتطابق CVEs.

كل ملاحظة في التقرير بتطلع بـ **CVSS 3.1 vector** محسوب من الـ spec (مش رقم مكتوب بالإيد)، وبدرجة ثقة (Confirmed / Potential / Informational / Not Verified)، وبالدليل الخام وبخطوة إصلاح. وتطابق الـ CVEs بيتم بـ **CPE** من vendor و product مؤكدين واستعلام **NVD**، وبيتكتب دايمًا **Potential** مش ثغرة مؤكدة. والتقرير بيطلع **JSON + HTML + PDF** في كل تشغيل.

> الأداة دي بتشتغل على الأسماء اللي انت مالكها أو مسموح لك تختبرها بس. التفويض في ملف `scope.txt`: قسم `in-scope:` وقسم `out-of-scope:`، واللي برّه الملف بيتخطّى وما بيتلمسش خالص. ولو الملف مش موجود الأداة بترفض تشتغل. وكل طلب خارج منها بيعدي على حاكم معدل واحد، فمفيش burst صامت على أي هدف.

---

## السكرين شوتس من تشغيل حقيقي

كل الدليل هنا من **هدف اختبار محلي** (`tests/lab_server.py`) فيه ثغرات مزروعة عن قصد — مش من موقع حقيقي على الإنترنت. ده مقصود: الأداة بتثبت نفسها على هدف معروف محتواه، مش على نظام حد تاني.

**1) الترمينال:**

![SMRecon terminal run](assets/terminal.png)

**2) تقرير الـ HTML — الملخص والملاحظات (نفس تشغيل الاب):**

![SMRecon report overview](assets/report-overview.png)

**3) تقرير الـ HTML — الجداول والتفاصيل:**

![SMRecon report details](assets/report-details.png)

**4) قسم Assessment Confidence & Limitations في التقرير:**

![Assessment Confidence and Limitations](assets/report-confidence.png)

**5) اختبارات القبول — 15/15:**

![Acceptance tests](assets/acceptance-v230.png)

**6) تقرير الـ PDF (أول صفحة) — بيتولد في نفس التشغيل:**

![SMRecon PDF report](assets/report-pdf.png)

---

## بيعمل إيه بالظبط

| المرحلة | اللي بيحصل |
| --- | --- |
| **1. Scope pin + DNS** | تثبيت الاسم على عناوين معتمدة قبل أي اتصال، ورفض العناوين الخاصة والـ loopback، ثم A, AAAA, CNAME, NS, MX, TXT, SOA, CAA ومحاولة **zone transfer (AXFR)** على كل سيرفر NS |
| **2. Subdomains** | شهادات الـ **Certificate Transparency** (crt.sh, Cert Spotter, HackerTarget) + wordlist + permutations، مع كشف **wildcard DNS** عشان ميجيبش نتايج وهمية |
| **3. Ports and services** | فحص **TCP** (top ports أو **65535 بورت كاملة** أو رينج مخصص)، ومع كل بورت مفتوح **service و version detection** من البانر والبروتوكول (SSH, FTP, SMTP, HTTP, TLS, MySQL, Redis)، وكمان **UDP** على 53 و 123 و 1900 |
| **4. HTTP, TLS and certificate** | الحالة والعنوان والتقنيات، و**TLS audit** موثّق: النسخ المدعومة (1.0 → 1.3)، الشفرات الضعيفة (RC4/3DES/NULL/EXPORT)، وتقييم منفصل للـ **configuration** (6 نقاط) وللـ **certificate** (3 نقاط) مع أسباب كل درجة في `docs/TLS-GRADING.md` |
| **5. Web surface** | 10 security headers، أعلام الكوكيز (Secure/HttpOnly/SameSite)، الـ HTTP methods و TRACE، **robots.txt و sitemap**، بصمة التقنيات والـ **WAF/CDN**، **22 مسار حساس + 9 لوحات إدارة** مع تحقق من محتوى الملف، **CORS**، و **open redirect** |
| **6. Takeover, cloud and CVEs** | **subdomain takeover** بـ 26 بصمة خدمة، **S3 buckets** (public listing / اسم محجوز)، 12 خدمة مكشوفة على البورتات (Redis, Docker, RDP, MongoDB...)، وتطابق **CPE → NVD** بنطاقات النسخ |
| **7. Scoring and reports** | CVSS 3.1 لكل ملاحظة، درجة ثقة، دليل خام، خطوة إصلاح، درجة خطر نهائية، وتقرير **JSON + HTML + PDF** بنفس المحتوى |

| الواجهة | اللي بتعمله |
| --- | --- |
| **قائمة تفاعلية** | كل الإعدادات برقم، إعادة رسم بعد كل تغيير، تشغيل الفحص، رجوع للقايمة بالنتايج، وإلغاء بـ Ctrl+C |
| **help وصفي** | `--help` بأقسام: general / target and scope / scan options / output / configuration / examples / authorized use، و`--version`، ونفس النص من خيار 12 في القايمة |
| **ملف التفويض** | `scope.txt` بـ `in-scope:` و `out-of-scope:` (والوايلدكارد)، الـ out-of-scope بيكسب دايمًا، ورفض التشغيل من غير ملف، وقسم في التقرير بيقول إيه اللي اتخطّى |
| **حماية النطاق** | ملف التفويض + IP pinning + حظر العناوين الخاصة + رفض أي redirect لاسم تاني — في الـ CLI وفي القائمة بنفس الكود |
| **معدل الطلبات** | حاكم واحد لكل الطلبات: `RATE_LIMIT` طلب/ثانية، طلب واحد لنفس الـ host، تأخير `HOST_DELAY` بينهم، و`--slow` يبطّأ أكتر — ماشي على البورتات والـ HTTP و DNS برضه |

## اختبارات القبول

22 اختبار على هدف محلي، وكلها لازم تعدي قبل أي إصدار:

```bash
python3 tests/lab_server.py 9080 &
python3 tests/acceptance.py
```

بتغطي: حساب CVSS 3.1، إن مفيش CVE بيتخترع، إن الـ CPE مش بيتبني من بانر غامض، قواعد تقييم TLS، حظر العناوين الخاصة و IPv4-mapped IPv6، DNS rebinding، سلاسل الـ redirects، متغيرات البروكسي، وتطابق النتايج بين JSON و HTML و PDF.

## النتيجة على الهدف المحلي

الهدف هو `tests/lab_server.py` — سيرفر محلي مزروع فيه ثغرات عن قصد، عشان كل وحدة تتحقق على حاجة حقيقية معروفة:

| الحاجة | النتيجة |
| --- | --- |
| درجة الخطر | **100 / 100** — Grade **E** |
| عدد الملاحظات | 23 (2 critical, 3 high, 6 medium, 8 low, 4 info) |
| أخطرها | `.env` مكشوف (9.1)، `.git/HEAD` مكشوف (9.1)، `backup.zip` (7.5) |
| Web | CORS بيعكس الـ Origin مع credentials (7.4)، open redirect (4.3)، TRACE شغّال |
| TLS | شهادة موقّعة ذاتيًا → certificate grade **F**، و configuration منفصل |
| CVEs | nginx 1.18.0 و OpenSSH 9.2p1 كـ **Potential match** ببانر و CPE واضحين |

كل رقم هنا طالع من تشغيل حقيقي على الهدف ده، وكل ملاحظة معاها دليلها الخام في التقرير.

---

## التشغيل التفاعلي (من غير أي أوامر)

```bash
python smrecon.py
```

من غير أي flag الأداة بتفتح **قائمة تفاعلية** فيها كل الإعدادات، وبتغيّر أي حاجة برقم، وبعد كل تغيير القايمة بتترسم تاني بالإعداد الجديد، وفي الآخر تختار **11** يشتغل الفحص ويرجعك للقايمة بنتايج ومسارات التقرير.

![Interactive menu](assets/menu.png)

بعد ما تغيّر إعدادات:

![Settings changed](assets/menu-settings.png)

- **0** يخرج، و **12** يطبع نفس شرح `--help`.
- **Ctrl+C** وقت الفحص بيلغي ويرجعك للقايمة.
- بيشتغل بـ `input()` عادي، فمفيش curses ولا مكتبات — يشتغل من كيبورد الموبايل في Termux، وعلى شاشة ضيقة بيستبدل حروف البلوك بسطر بسيط.
- كل اللي بيتعمل من القايمة بيمشي على **نفس الكود** بتاع الـ flags: نفس حماية النطاق، نفس الـ IP pinning، ونفس قواعد v2.1. مفيش أي طريق مختصر.

## الـ help

![Help output](assets/help.png)

`--help` مقسّم لأقسام (target and scope / scan options / output / configuration / examples / authorized use)، وكل flag مكتوب معاه معناه والقيمة الافتراضية والقيم المقبولة. و`--version` بيطبع النسخة.

## التشغيل بالأوامر

```bash
git clone https://github.com/MohamedAbuAl-Saud/SMRecon.git
cd SMRecon
cp .env.example .env
cp scope.txt.example scope.txt
python smrecon.py -t example.com
```

**`scope.txt` هو أول حاجة تعدّلها:** اكتب تحت `in-scope:` الأسماء اللي مسموح لك تختبرها (اسم عادي أو `*.domain`)، وتحت `out-of-scope:` أي اسم ممنوع. لو الملف مش موجود أو مفيهوش ولا اسم مسموح، الأداة بتقف وتقول لك، ومش بتلمس الشبكة.

`cp .env.example .env` بيعمل نسخة من الإعدادات الافتراضية، وبعدها تعدّل فيها اللي تحبه. ملف `.env` مش مرفوع على الريبو، فمن غيره الأداة بتشتغل بالإعدادات الافتراضية اللي في الكود.

من غير أي تثبيت. لو عايز تحدد التارجت من سطر الأوامر:

```bash
python smrecon.py -t example.com
```

| Flag | بيعمل إيه |
| --- | --- |
| `-t`, `--target` | التارجت (لازم يكون جوه `scope.txt`) |
| `--scope-file PATH` | ملف تفويض تاني غير `scope.txt` |
| `--slow` | يقسم المعدل على 4 ويضاعف التأخير، لهدف حساس |
| `--full-ports` | فحص **كل الـ 65535 بورت** بدل الـ top ports |
| `--port-range 1-1024` | رينج مخصص، أو `80,443,8000-8100` |
| `--no-ports` | يطنّش فحص البورتات |
| `--no-subdomains` | يطنّش مرحلة الـ subdomains |
| `--no-web` | يطنّش فحص الويب |
| `--no-cloud` | يطنّش فحص الـ buckets |
| `--output-dir` | مكان التقارير |
| `--color` | `auto` / `always` / `never` |

مثال أعمق فحص:

```bash
python smrecon.py -t example.com --full-ports
```

التقارير بتطلع في `output/` بتلات صيغ في كل تشغيل: `.json` و `.html` و `.pdf`. الـ PDF مكتوب بكود Python من الصفر — مفيش أي مكتبة PDF، وبيستخدم خطوط الـ PDF الأساسية عشان الملف يفضل خفيف وميتفتحش على أي جهاز بمشكلة.

---

## الإعدادات

كل حاجة ممكن تتغير في `.env` — التارجت، عدد الـ threads، الـ timeouts، سيرفرات الـ DNS، البورتات، مصادر الـ passive، والـ wordlist. الشرح بالتفصيل لكل متغير في **[DEVELOPER_GUIDE.md](DEVELOPER_GUIDE.md)**.

---

## الثقة والحدود

كل ملاحظة في التقرير ليها **درجة ثقة**، ودي اللي بتمنع إن كل مؤشر يتحول لثغرة مؤكدة:

| الثقة | معناها |
| --- | --- |
| **Confirmed** | اتأكدنا منها بدليل خام من السيرفر نفسه |
| **Potential** | تطابق محتمل (زي CVE من NVD على نسخة) ومحتاج تحقق |
| **Informational** | ملاحظة مفيدة بس مش خطر، وملهاش CVSS |
| **Not Verified** | حاجة ما اتنفحصتش أو مصدرها كان مش متاح، وده مكتوب في التقرير |

وفي قسم كامل اسمه **Assessment Confidence & Limitations** بيفصل الأربع خانات ويقول حدود الفحص: إيه اللي ما اتغطاش، وإيه اللي الشبكة منعته، وإن مفيش استغلال ولا دخول على أي منطقة محمية.

## CVSS و CVE

- كل ملاحظة ليها **CVSS 3.1 vector** حقيقي، والـ score بيتحسب من الـ vector بقواعد الـ spec (مش رقم مكتوب بالإيد).
- الـ CVSS **منفصل** عن تصنيف الأداة الداخلي، والملاحظات اللي مينفعش تتقييم بتتكتب **not scored**.
- تطابق الـ CVE بيتم بـ **CPE** واستعلام **NVD** مع احترام نطاقات النسخ، والنتيجة بتتكتب **Potential CVE match** — مش ثغرة مؤكدة.
- لو NVD مش متاح، الأداة بتكمل بالـ cache المحلي وبتسجل ده في **Not Verified**.

## حماية النطاق

- **IP pinning:** الاسم بيتحول لعناوين مرة واحدة، وكل اتصال بيتأكد إنه رايح لنفس العنوان.
- العناوين الخاصة والـ loopback والـ link-local محظورة افتراضيًا (IPv4 و IPv6).
- أي redirect لاسم تاني بيترفض، وملف التفويض مش ممكن يتخطى برد DNS.
- **معدل واحد للتشغيل كله:** `RATE_LIMIT=15` طلب/ثانية، `HOST_CONCURRENCY=1` طلب واحد في المرة لنفس الـ host، و`HOST_DELAY=0.15` ثانية بين كل طلب والتاني. الحاكم راكب على نقطة الاتصال نفسها (`net.Pinner.connect`)، فالبورتات والـ HTTP و DNS كلهم بيعدّوا عليه — مفيش موديول بيبعت بسرعة من وراه.

## الدقة قبل الكمية

الأداة مش بتزوّد ملاحظات عشان تبان كبيرة. القواعد اللي بتمنع الـ false positives:

- **soft-404 baseline:** قبل ما تفحص أي مسار، بتطلب مسار عشوائي وتشوف السيرفر بيرد إيه. أي مسار بيرد بنفس الشكل بيتشال.
- **تحقق من المحتوى:** `.git/HEAD` لازم يبدأ بـ `ref:`، `.env` لازم يكون فيه `=`، الـ zip لازم يبدأ بـ `PK`، غير كده مش ملاحظة.
- **كشف الـ challenge:** لو الـ edge رد بصفحة تحقق (Vercel/Cloudflare checkpoint) الأداة بتقول كده وبتوقف فحص الهيدرز، بدل ما تطلع 10 ملاحظات وهمية من صفحة الـ WAF.
- **wildcard DNS:** لو كل اسم تحت الدومين بيرد، الـ wordlist بيتقفل والنتايج الوحيدة المعتبرة هي أسماء شهادات الـ CT.
- **CVSS مش تخمين:** كل ملاحظة ليها score محسوب من نوعها وأثرها، والخطورة (critical/high/medium/low/info) بتتحدد من الـ score.

## الأخلاق والقانون

الأداة دي للاختبار المسموح بس. استخدمها على أسماء انت مالكها أو عندك تصريح مكتوب باختبارها. الاستطلاع على أنظمة غيرك من غير إذن مخالف للقانون في مصر وفي كل حتة تقريبًا، ومش مسؤولية المؤلف.

## الرخصة

**MIT** — شوف ملف [LICENSE](LICENSE).

**Mohamed Abualsaud SM** — [@A_Y_TR](https://t.me/A_Y_TR) — [mohamed-abualsaud.vercel.app](https://mohamed-abualsaud.vercel.app)
