# Changelog

## 2.2.0 — 2026-12-31

### واجهة ترمينال تفاعلية
- تشغيل من غير أي flag بيفتح **قائمة مرقّمة** فيها كل الإعدادات (target، port profile، port range، subdomains، web، cloud، threads، timeout، DNS، output) وبتترسم تاني بعد كل تغيير.
- **11** يشغّل الفحص ويرجع للقايمة بنتايج ومسارات JSON و HTML و PDF، **0** يخرج، **12** يطبع نفس الـ help، و **Ctrl+C** يلغي الفحص ويرجع.
- `input()` عادي من غير curses، ومقاس الشاشة الضيقة بيتعامل معاه (بدون حروف بلوك).
- القايمة بتبني نفس `settings` اللي الـ flags بتبنيها، فبتمشي على نفس `run_scan`: نفس حماية النطاق والـ pinning وقواعد v2.1 — مفيش أي تجاوز.

### help وصفي
- `--help` مقسّم: general / target and scope / scan options / output / configuration / examples / authorized use، وكل flag بمعناه وافتراضيه وقيمه.
- `--version`.

### تصحيحات من المراجعة (أمان ودقة)
- **CPE مش من البانر لوحده:** لازم vendor و product مؤكدين من جدول mapping، والنسخة لازم تكون رقم نضيف. البانر الغامض أو الناقص أو نسخة رينج = **Not Verified** مع السبب، ومفيش أي match.
- كل تطابق محتمل بيعرض **نص البانر** و**الـ CPE** اللي اتبنى، عشان القارئ يحكم بنفسه.
- **IPv4-mapped IPv6** (`::ffff:10.0.0.1`) بتتفك للعنوان الأصلي وبتتحظر زي العناوين الخاصة.
- **متغيرات البروكسي** (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`) بتتسجل وبتتطنّش: كل الاتصالات سوكيتات خام للعنوان المثبت، فمفيش مكتبة HTTP تقدر تلتف حول الـ pinning.
- **كل hop في سلسلة redirects** بيتحقق منه لوحده.
- كل الأدلة في الريبو من **هدف اختبار محلي** — مفيش أي ادعاء إن الأداة اتجربت على موقع إنتاجي.

## 2.1.0 — 2026-12-31

النسخة دي بتخلي التقرير يقول الحقيقة عن نفسه: كل رقم متحسوب، وكل تطابق CVE اتحط في مكانه الصح، وكل ملاحظة معروف هي مؤكدة ولا محتملة.

### CVSS 3.1 حقيقي
- محرك `modules/cvss.py` بيحسب الـ base score من AV/AC/PR/UI/S/C/I/A بقواعد الـ spec، مع الـ Roundup الصح.
- كل ملاحظة بتحمل **vector + score + rating**، والـ vector هو المصدر — الـ score بيتحسب منه مش العكس.
- الملاحظات اللي مينفعش تتقييم (زي "السيرفر بيعرّف نفسه") مالهاش CVSS خالص، وبتتكتب "not scored".
- **الـ CVSS منفصل تمامًا عن تصنيف الأداة الداخلي**: حقول مختلفة، وأسماء مختلفة في التقرير.

### CVE / CPE
- استخراج product و version من البانر، وبناء **CPE 2.3** لما تكون المعلومات كفاية.
- استعلام **NVD** مع احترام `versionStartIncluding/Excluding` و `versionEndIncluding/Excluding` — مش مقارنة رقم نسخة بس.
- **cache محلي** (`data/cve-cache.json`) عشان يشتغل أوفلاين، ومهلة قصيرة: لو NVD بطيء أو بيرفض، الأداة بتكمل وبتسجل ده في "Not Verified".
- كل تطابق بيتكتب **Potential CVE match** وبيتطلب تحقق، مش ثغرة مؤكدة.

### TLS بتقييم موثّق
- `docs/TLS-GRADING.md` فيه القواعد كاملة (نقطة بنقطة) ومصدرها.
- التقييم اتفصل: **configuration grade** (6 نقاط) و**certificate grade** (3 نقاط)، وكل درجة معاها أسبابها.
- التقرير بيقول صريح إنه **scheme بتاع الأداة** مش درجة SSL Labs.

### حماية النطاق (Scope)
- **IP pinning**: الاسم بيتحول لعناوين مرة واحدة في البداية، وكل اتصال بيتأكد إنه رايح للعنوان المثبت.
- **حظر** العناوين الخاصة والـ loopback والـ link-local والـ reserved افتراضيًا (IPv4 و IPv6).
- إعادة تحقق مع كل اتصال ومع كل redirect، وأي redirect لاسم تاني بيترفض.
- `ALLOWED_TARGETS` مش ممكن تتخطى برد DNS أو redirect.

### التقرير
- كل ملاحظة: الاسم، الدليل الخام، درجة الثقة، CVSS vector، CVE/CPE لو فيه تطابق، الأثر المحتمل، الإصلاح.
- قسم جديد بالظبط باسم **Assessment Confidence & Limitations** بأربع خانات: Confirmed / Potential / Informational / Not Verified.
- قسم الحدود بيسجل كل حاجة ما اتفحصتش وليه.

### اختبارات القبول
- `tests/acceptance.py`: 10 اختبارات (CVSS، CVE، قواعد TLS، DNS rebinding، العناوين الخاصة، redirect خارج النطاق، تطابق JSON/HTML/PDF) وكلها بتعدي.

## 2.0.0 — 2026-12-31

النسخة دي مش تجميل، دي محرك فحص جديد.

### محرك أعمق
- **Ports:** فحص TCP كامل لحد **65535 بورت** (`--full-ports`)، أو رينج مخصص (`--port-range`)، مع **service و version detection** لكل بورت مفتوح من البانر والبروتوكول (SSH, FTP, SMTP, HTTP, TLS, MySQL, Redis)، وكمان **UDP** على 53 و 123 و 1900.
- **DNS:** سجل CAA، محاولة **zone transfer (AXFR)** على كل سيرفر NS مع تسجيل الرد، وتجميع كامل للسجلات.
- **Subdomains:** مصادر **Certificate Transparency** + wordlist + permutations، وكشف **wildcard DNS** بيمنع النتايج الوهمية.
- **TLS:** النسخ المدعومة من 1.0 لـ 1.3، الشفرات الضعيفة (RC4/3DES/NULL/EXPORT)، الشهادة وصلاحيتها وتغطيتها للاسم، و **grade** من A+ لـ F.
- **Web:** 10 security headers، أعلام الكوكيز، الـ methods و TRACE، robots.txt و sitemap، بصمة التقنيات والـ WAF/CDN، **path enumeration** لـ 22 مسار حساس + 9 لوحات إدارة، **CORS**، و **open redirect**.
- **Checks:** takeover بـ **26 بصمة** خدمة، **S3 buckets**، خدمات مكشوفة (Redis, Docker, RDP, MongoDB...)، وتلميحات **CVE** حسب النسخة.

### دقة مش كمية
- كل ملاحظة ليها **CVSS score** و**دليل خام** و**خطوة إصلاح**.
- **soft-404 baseline** قبل فحص المسارات.
- تحقق من **محتوى** الملف قبل الإبلاغ عنه (`ref:` للـ git، `PK` للـ zip، `=` للـ .env).
- كشف صفحة تحقق الـ WAF والامتناع عن فحص الهيدرز عليها.
- إصلاح **false positive** في فحص الـ open redirect (كان بيعدّي التحويل العادي لـ HTTPS).
- rate limiting وthreads محدودة، من غير أي تعليق أو انفجار threads.

### جديد في التشغيل
- شاشة بداية بحروف بلوك.
- تقرير **PDF** بيتولد مع كل تشغيل، مكتوب بكود Python من غير مكتبات.
- `tests/lab_server.py`: هدف اختبار محلي فيه ثغرات مزروعة (`.env`, `.git`, backup, CORS, redirect, TRACE, SSH قديم, شهادة موقعة ذاتيًا) للتحقق من كل وحدة.

## 1.0.0 — 2026-12-31

- النسخة الأولى: DNS، subdomains، HTTP/TLS، بورتات، takeover، تقرير JSON و HTML.
