# Changelog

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
