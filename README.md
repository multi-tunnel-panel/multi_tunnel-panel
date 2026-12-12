# Multi-Tunnel Panel

**Multi-Tunnel** یک پنل مدیریتی چندنودی برای مدیریت کاربران، اشتراک‌ها، نمایندگان، Inbound/Outbound و سرویس‌های شبکه است. معماری پروژه از یک Master مرکزی و چند Node Agent تشکیل می‌شود. Master وضعیت مطلوب را نگه می‌دارد و Agent تنظیمات مجاز را روی نود اعمال می‌کند.

پشتیبانی از هر نوع تونل یا Outbound به‌صورت خودکار وجود ندارد؛ هر فناوری جدید به Driver و تست مستقل نیاز دارد.

## قابلیت‌ها

- داشبورد فارسی مدیریت مرکزی و معماری چندنودی Master/Agent
- مدیریت مدیر و نماینده؛ هر نماینده فقط اشتراک‌های خودش را مدیریت می‌کند
- ساخت اشتراک با حجم، انقضا، برچسب، قالب صفحه و سقف دستگاه
- لینک اشتراک برای VLESS، VMess، Trojan، Shadowsocks، Hysteria2 و TUIC
- خروجی Clash و صفحه عمومی اشتراک با لینک‌های اختصاصی
- ثبت دستگاه با اعتبارنامه مستقل، امکان لغو دستگاه و محدودیت تعداد Slot
- توزیع اشتراک‌های جدید روی نود کم‌بار با توجه به CPU، RAM، Disk و تعداد اشتراک‌های تخصیص‌یافته
- عملیات گروهی فعال/غیرفعال‌سازی، ریست مصرف، تمدید، حذف و تخصیص مجدد نود
- گزارش CPU/RAM/Disk، پایش دوره‌ای heartbeat و تشخیص آفلاین‌شدن نود
- شمارش مصرف واقعی هر کاربر از طریق Xray Stats API در صورت فعال‌سازی
- هشدار مصرف ۸۰٪ و اتمام حجم در صورت فعال بودن گزارش مصرف Xray
- اعلان تلگرام برای ایجاد اشتراک، عملیات گروهی، عبور از آستانه مصرف و آفلاین‌شدن نود
- DNS Forwarder مدیریت‌شده با Unbound، انتخاب upstream، IP شنونده و پورت
- محدودیت DNS بر اساس IPv4/IPv6 و CIDR با سیاست پیش‌فرض deny
- Driverهای مدیریت‌شده برای WireGuard، OpenVPN Client و sing-box؛ همگام‌سازی کاربران با sing-box و پشتیبانی اختیاری Xray
- بکاپ سازگار SQLite از داخل پنل
- SQLite WAL، ایندکس‌ها و صفحه‌بندی برای فهرست‌های بزرگ

## پیش‌نیازها

- Master: Debian/Ubuntu، Python 3.10+ و دسترسی HTTPS از Agentها
- هر Node: Debian/Ubuntu، Python 3، دسترسی به Master و بسته‌های مورد نیاز Driverهای فعال
- DNS مدیریت‌شده: Unbound
- WireGuard/OpenVPN: wireguard-tools و openvpn
- مدیریت Inbound و کاربر: نسخه سازگار sing-box یا Xray

## نصب Master

~~~bash
git clone https://github.com/multi-tunnel-panel/multi_tunnel-panel.git
cd multi_tunnel-panel
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
~~~

در فایل .env مقادیر تصادفی و قوی تنظیم کنید:

~~~bash
openssl rand -hex 32
~~~

خروجی‌های جداگانه را برای MULTITUNNEL_SESSION_SECRET و MULTITUNNEL_API_TOKEN قرار دهید. نام کاربری و رمز مدیر اولیه را نیز در MULTITUNNEL_ADMIN_USER و MULTITUNNEL_ADMIN_PASSWORD تعیین کنید. رمز مدیر اولیه فقط هنگام ساخت دیتابیس جدید استفاده می‌شود؛ تغییر متغیر محیطی، رمز مدیر موجود در دیتابیس را عوض نمی‌کند.

اجرای آزمایشی:

~~~bash
uvicorn main:app --host 127.0.0.1 --port 8000
~~~

در محیط عملیاتی پنل را پشت Nginx/Caddy و HTTPS اجرا کنید و MULTITUNNEL_COOKIE_SECURE=1 را فعال نگه دارید. فایل .env را با دسترسی محدود نگه دارید.

### اجرای Master با systemd (اختیاری)

فایل multitunnel-master.service نمونه است. مسیرها و کاربر سرویس را با سرور هماهنگ کنید:

~~~bash
sudo useradd --system --home /opt/multi-tunnel --shell /usr/sbin/nologin multitunnel
sudo mkdir -p /opt/multi-tunnel
sudo chown -R multitunnel:multitunnel /opt/multi-tunnel
~~~

پروژه و فایل .env را در مسیر مشخص‌شده قرار دهید، سپس:

~~~bash
sudo cp multitunnel-master.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now multitunnel-master
sudo systemctl status multitunnel-master
~~~

## نصب Node Agent

روی هر نود:

~~~bash
sudo apt update
sudo apt install -y python3 python3-venv wireguard-tools openvpn unbound
~~~

سپس فایل‌های پروژه/Agent را در مسیر نصب قرار دهید:

~~~bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r agent-requirements.txt
cp agent.env.example .env.agent
~~~

در .env.agent مقادیر Master URL، توکن API و Node ID همان نود را وارد کنید. توکن Agent باید با MULTITUNNEL_API_TOKEN در Master برابر باشد. برای شروع MULTITUNNEL_APPLY=0 را نگه دارید تا Agent فقط اعتبارسنجی کند. بعد از بکاپ و بررسی خروجی، برای اعمال واقعی MULTITUNNEL_APPLY=1 بگذارید.

Agent برای مدیریت سرویس‌های سیستم ممکن است به دسترسی root نیاز داشته باشد. فایل multitunnel-agent.service نمونه‌ای برای systemd است؛ قبل از فعال‌سازی، مسیرها و سطح دسترسی را بازبینی کنید. فقط Driverهایی را نصب و فعال کنید که استفاده می‌کنید.

## DNS با محدودیت IP

در پنل بخش «DNS و محدودیت IP» یک پروفایل برای نود بسازید:
- Listen IP و پورت
- یک یا چند upstream از نوع IP
- فهرست IP/CIDRهای مجاز، هر مورد در یک خط

نمونه:

~~~text
Upstream:
1.1.1.1
8.8.8.8

Allowed:
203.0.113.10/32
2001:db8:1234::/48
~~~

برای هر نود در حال حاضر یک پروفایل DNS مدیریت‌شده تعریف می‌شود. دسترسی عمومی /0 رد می‌شود و درخواست‌ها به‌صورت پیش‌فرض رد هستند. فایروال نود را نیز طوری تنظیم کنید که پورت DNS فقط از IP/CIDRهای مجاز قابل دسترسی باشد؛ ACL داخل Unbound جایگزین فایروال نیست.

## گزارش مصرف واقعی کاربران (Xray)

شمارش مصرف هر کاربر از طریق Xray Stats API پیاده شده و به‌صورت خودکار روی همه Coreها کار نمی‌کند. برای فعال‌سازی:

1. Xray را با API محلی و سرویس StatsService اجرا کنید.
2. آمار ترافیک کاربران را در policy فعال کنید.
3. پورت API را فقط روی loopback نگه دارید؛ آن را روی اینترنت عمومی باز نکنید.
4. مسیر XRAY_CONFIG_PATH را از حالت comment خارج کنید و آن را به فایل واقعی Xray تنظیم کنید؛ سپس MULTITUNNEL_CORE=xray یا both، مقدار XRAY_STATS_ENABLED=1 و XRAY_STATS_SERVER=127.0.0.1:10085 را در .env.agent قرار دهید.

نمونه اجزایی که باید با تنظیمات فعلی Xray خود ادغام کنید (کل فایل کانفیگ را با این قطعه جایگزین نکنید):

~~~json
{
  "stats": {},
  "api": {
    "tag": "api",
    "services": ["StatsService"]
  },
  "inbounds": [
    {
      "listen": "127.0.0.1",
      "port": 10085,
      "protocol": "dokodemo-door",
      "settings": {"address": "127.0.0.1"},
      "tag": "api"
    }
  ],
  "routing": {
    "rules": [
      {"type": "field", "inboundTag": ["api"], "outboundTag": "api"}
    ]
  },
  "policy": {
    "levels": {
      "0": {
        "statsUserUplink": true,
        "statsUserDownlink": true
      }
    }
  }
}
~~~

همچنین باید inbound محلی API با tag برابر api را طبق مستندات Xray تعریف کنید. بعد از راه‌اندازی، Agent شمارنده‌های تجمعی هر کاربر را به Master گزارش می‌دهد؛ Master اختلاف شمارنده‌ها را محاسبه و مصرف را ثبت می‌کند. اگر Stats API فعال نباشد، مصرف واقعی کاربر به‌روزرسانی نمی‌شود و سهمیه بر اساس داده جدید قابل اتکا نخواهد بود. برای sing-box هنوز collector مصرف per-user در این نسخه فعال نشده است.

## دستگاه‌ها و محدودیت تعداد

هر اشتراک جدید یک Slot اولیه دارد و می‌توان تعداد Slotها را هنگام ساخت (۱ تا ۲۰) تعیین کرد. هر دستگاه ثبت‌شده اعتبارنامه مستقل و لینک اختصاصی می‌گیرد و امکان لغو آن وجود دارد.

این قابلیت **مدیریت Slot دستگاه** است، نه تشخیص سخت‌افزاری HWID. پروتکل‌های استاندارد VLESS/VMess/Trojan و مشابه آن‌ها شناسه سخت‌افزاری قابل اتکایی ارسال نمی‌کنند؛ بنابراین لینک اختصاصی همچنان یک راز قابل‌اشتراک‌گذاری است. برای HWID واقعی، کلاینت اختصاصی یا برنامه‌ای که Device ID را با API ثبت کند لازم است. اشتراک‌های قدیمی برای حفظ سازگاری لینک قبلی را نگه می‌دارند تا زمانی که اولین دستگاه جدید برایشان ثبت شود.

## توزیع بار و عملیات گروهی

اشتراک‌های جدید به‌صورت خودکار روی نود کم‌بار تخصیص می‌یابند. نمره انتخاب بر اساس CPU، RAM، Disk و تعداد اشتراک‌های فعال تخصیص‌یافته است. اشتراک‌های قدیمی که هنوز نود مشخص ندارند، برای حفظ سازگاری روی مدل چندنودی قبلی باقی می‌مانند. مدیر می‌تواند اشتراک‌های انتخاب‌شده را از عملیات گروهی به نود کم‌بار دیگری منتقل کند.

عملیات گروهی مدیر و نماینده شامل فعال‌سازی، غیرفعال‌سازی، تغییر وضعیت، ریست مصرف، تمدید و حذف است؛ تخصیص مجدد نود فقط در اختیار مدیر است.

## اعلان تلگرام

برای فعال‌کردن اعلان‌ها در فایل .env مقدارهای زیر را تنظیم کنید. پایش وضعیت نودها به‌صورت دوره‌ای اجرا می‌شود؛ فاصله آن با MULTITUNNEL_HEALTH_CHECK_SECONDS قابل تنظیم است (پیش‌فرض ۲۰ ثانیه):

~~~env
MULTITUNNEL_TELEGRAM_BOT_TOKEN=توکن_ربات
MULTITUNNEL_TELEGRAM_CHAT_ID=شناسه_چت
~~~

اگر هر دو مقدار خالی باشند، اعلان‌ها غیرفعال می‌مانند. توکن ربات را در مخزن عمومی قرار ندهید.

## بکاپ و امنیت

- دیتابیس SQLite حاوی شناسه‌ها و اعتبارنامه‌های اتصال کاربران است و در این نسخه رمزنگاری at-rest ندارد؛ دسترسی فایل دیتابیس و بکاپ‌ها را محدود و آن‌ها را در محل امن نگهداری کنید.
- بکاپ دیتابیس از مسیر «دریافت بکاپ دیتابیس» در داشبورد مدیر قابل دریافت است.
- از .env، دیتابیس و فایل‌های پیکربندی نودها نسخه پشتیبان امن تهیه کنید.
- از HTTPS و MULTITUNNEL_COOKIE_SECURE=1 استفاده کنید.
- رمز مدیر، Session Secret و API Token را از مقادیر نمونه تغییر دهید.
- API مربوط به Xray را فقط روی loopback نگه دارید.
- توکن‌ها، رمزها و کلیدهای خصوصی را در Git commit نکنید.
- احراز هویت دومرحله‌ای عمداً در این نسخه اضافه نشده است.

## تست

~~~bash
python -m unittest discover -v
python -m compileall -q .
~~~

تغییرات شبکه را ابتدا در محیط آزمایشی و با MULTITUNNEL_APPLY=0 بررسی کنید. موفقیت systemd یا اعتبارسنجی فایل به معنی موفقیت handshake یا اتصال اینترنتی نیست.

## مخزن و گزارش مشکل

[GitHub — multi_tunnel-panel](https://github.com/multi-tunnel-panel/multi_tunnel-panel)


## رفع فوری فایل حساسِ commit‌شده

اگر فایل `agent.env`، دیتابیس SQLite، یا هر فایل حاوی credential به Git اضافه شد، صرفاً حذف آن از آخرین نسخه کافی نیست؛ نسخه‌های قبلی ممکن است در تاریخچه Git باقی بمانند.

1. مقدار `MULTITUNNEL_API_TOKEN` را در محیط Master با یک مقدار تصادفی جدید (حداقل ۳۲ کاراکتر) جایگزین و Master را restart کنید.
2. مقدار جدید را در فایل محلی `.env.agent` تمام Nodeها قرار دهید و Agentها را restart کنید. فایل واقعی را در Git commit نکنید.
3. اگر `.env` یا `MULTITUNNEL_SESSION_SECRET` افشا شده، Session Secret را عوض کنید؛ نشست‌های قبلی نامعتبر خواهند شد.
4. اگر دیتابیس واقعی افشا شده، آن را حاوی اطلاعات حساس فرض کنید: دسترسی‌ها و لینک‌های اشتراک را بازبینی و در صورت لزوم اعتبارنامه‌ها/اشتراک‌های در معرض خطر را تعویض کنید.
5. برای پاک‌کردن فایل از تاریخچه، از روش هماهنگ‌شده بازنویسی تاریخچه Git (برای مثال `git filter-repo`) استفاده کنید. این کار به force-push و هماهنگی همه cloneها نیاز دارد؛ قبل از آن backup بگیرید. حذف فایل در یک commit جدید، تاریخچه قبلی را پاک نمی‌کند.

**هشدار:** هرگز توکن قدیمی را دوباره استفاده نکنید؛ rotation باید در Master و همه Agentها کامل شود.
