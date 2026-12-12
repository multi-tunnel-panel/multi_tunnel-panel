# Multi-Tunnel Panel — 1.0.0 — نزدیک به کلاس پاسارگارد

پنل مدیریتی فارسی چندنودی با Master API و Node Agent. این نسخه سه Driver جداگانه اضافه می‌کند؛ صرف ثبت رکورد در دیتابیس به‌تنهایی به معنی برقراری تونل نیست.

## هویت بصری نسخه 0.11.1

لوگوی اختصاصی Multi-Tunnel در مسیر `static/multi-tunnel-logo.png` قرار گرفته و در صفحه ورود، داشبورد مدیر، پنل نماینده، صفحه سابسکریپشن و آیکون مرورگر استفاده می‌شود. فایل از مسیر `/static/multi-tunnel-logo.png` سرو می‌شود.

## قابلیت‌های این نسخه

- **مدیریت ظاهر سابسکریپشن + محدودیت نماینده:** تب مستقل «سابسکریپشن» در داشبورد با قالب‌های متعدد؛ مدیر قالب پیش‌فرض پنل را تعیین می‌کند. **نماینده فقط به کانفیگ‌های خودش دسترسی دارد** و هنگام ساخت هر اشتراک می‌تواند قالب همان کانفیگ را جداگانه انتخاب کند. قالب پیش‌فرض نماینده فقط روی کانفیگ‌های بعدی خودش (در صورت انتخاب‌نکردن قالب) اثر دارد و به کانفیگ‌ها یا قالب مدیر دسترسی ندارد. قالب هر اشتراک در دیتابیس ذخیره می‌شود و روی صفحه عمومی `/s/{id}` همان اشتراک اعمال می‌شود.

- **مقیاس نود و کاربر بالا (0.12.0):** حالت WAL و cache برای SQLite، ایندکس روی owner_id/node_id/status، صفحه‌بندی لیست اشتراک و نود (پیش‌فرض ۵۰، قابل تنظیم با `MULTITUNNEL_PAGE_SIZE`)، سقف سخت بارگذاری لیست (`MULTITUNNEL_LIST_HARD_CAP`)، و API state محدودشده تا داشبورد با هزاران رکورد قفل نشود.

- **WireGuard:** ساخت فایل مستقل برای هر Outbound در `/etc/wireguard/mt-<id>.conf`، اعتبارسنجی اولیه با `wg-quick strip` و اجرای واحد محدود `wg-quick@mt-<id>`.
- **OpenVPN Client:** ذخیره فایل مجزا در `/etc/openvpn/client/mt-<id>.conf` و اجرای `openvpn-client@mt-<id>`. کانفیگ باید از نوع client و شامل `remote` باشد. دستورهای اسکریپتی/افزونه‌ای پرخطر مثل `up`, `down`, `plugin`, `script-security` و `management` رد می‌شوند.
- **DNS برای sing-box:** تبدیل `servers[]` به `dns.servers` و افزودن قانون `hijack-dns` در صورت نبودن آن.
- **حفظ کانفیگ فعلی sing-box:** فقط Outboundها و DNS tagهایی که با `mt-` ساخته شده‌اند جایگزین می‌شوند؛ سایر inboundها، routeها، DNSها و تنظیمات موجود حفظ می‌شوند. فایل قبل از اعمال به `.bak` کپی می‌شود و در صورت شکست restart بازگردانی می‌شود.
- اجرای دستورها محدود به مسیرهای ثابت و systemd unitهای تولیدشده از شناسه عددی رکورد است؛ دستور دلخواه از پنل اجرا نمی‌شود.

## نمونه تنظیمات Outbound

### WireGuard

```json
{
  "interface": {
    "private_key": "WIREGUARD_PRIVATE_KEY",
    "address": ["10.66.0.2/32"],
    "mtu": 1420
  },
  "peers": [
    {
      "public_key": "SERVER_PUBLIC_KEY",
      "endpoint": "vpn.example.com:51820",
      "allowed_ips": ["0.0.0.0/0", "::/0"],
      "persistent_keepalive": 25
    }
  ]
}
```

برای هر Peer مقدار `public_key` و `allowed_ips` لازم است. `preshared_key`، `endpoint` و `persistent_keepalive` اختیاری‌اند. این Driver از ابزار استاندارد `wg-quick` و واحد `wg-quick@` سیستم استفاده می‌کند.

### OpenVPN Client

```json
{
  "config_text": "client\n dev tun\n proto udp\n remote vpn.example.com 1194\n resolv-retry infinite\n nobind\n persist-key\n persist-tun\n remote-cert-tls server\n auth-nocache\n"
}
```

اگر گواهی/کلید inline لازم است، بلوک‌های استاندارد `<ca>...</ca>`, `<cert>...</cert>` و `<key>...</key>` را داخل `config_text` قرار دهید. از مسیر فایل و دستورهای اجرایی خارجی استفاده نکنید. سرویس systemd باید قالب `openvpn-client@.service` را داشته باشد.

### DNS برای sing-box

```json
{
  "servers": [
    {"tag": "cloudflare-doh", "address": "https://1.1.1.1/dns-query", "detour": "direct"},
    {"tag": "google-doh", "address": "https://dns.google/dns-query", "detour": "direct"}
  ]
}
```

آدرس سرور باید با نسخه sing-box نصب‌شده سازگار باشد. Agent سرورهای تحت مدیریت را با tagهای `mt-dns-*` به آرایه `dns.servers` اضافه می‌کند و قانون `hijack-dns` را در صورت نبودن اضافه می‌کند. تنظیمات DNS قبلی حذف نمی‌شوند.

## نصب Master

```bash
cd Multi-Tunnel-Master
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

در `.env` مقادیر تصادفی و قوی برای `MULTITUNNEL_SESSION_SECRET` و `MULTITUNNEL_API_TOKEN` قرار دهید؛ همان API token باید روی Agent هم باشد. سپس:

```bash
uvicorn main:app --host 0.0.0.0 --port 8000
```

پورت پنل را پشت HTTPS reverse proxy قرار دهید. از توکن پیش‌فرض استفاده نکنید.

## نصب Node Agent روی Debian/Ubuntu

نصب بسته‌های مورد نیاز باید با توجه به توزیع و سیاست سرور انجام شود. برای فعال‌کردن هر Driver:

```bash
sudo apt update
sudo apt install -y wireguard-tools openvpn
```

sing-box را نیز طبق راهنمای رسمی نسخه مورد نظر نصب کنید، اگر Outbound/DNS مربوط به sing-box دارید. وابستگی Agent:

```bash
python3 -m venv /opt/multitunnel-agent/.venv
/opt/multitunnel-agent/.venv/bin/pip install -r agent-requirements.txt
cp agent.env.example /opt/multitunnel-agent/.env.agent
```

مقادیر Master URL، API token و Node ID را در فایل Agent وارد کنید. ابتدا `MULTITUNNEL_APPLY=0` بگذارید تا فقط آماده‌سازی/اعتبارسنجی انجام شود. پس از بررسی کانفیگ‌ها و تهیه بکاپ، برای اعمال واقعی مقدار را به `1` تغییر دهید و Agent را با دسترسی‌های لازم اجرا کنید.

## متغیرهای Agent

- `MULTITUNNEL_MASTER_URL`, `MULTITUNNEL_API_TOKEN`, `MULTITUNNEL_NODE_ID`
- `MULTITUNNEL_POLL_SECONDS` (حداقل ۵ ثانیه)
- `MULTITUNNEL_APPLY=0|1` (پیش‌فرض امن: 0)
- `SINGBOX_CONFIG_PATH`, `SINGBOX_BINARY`, `SINGBOX_SERVICE`
- `WIREGUARD_CONFIG_DIR` (پیش‌فرض `/etc/wireguard`)
- `OPENVPN_CLIENT_DIR` (پیش‌فرض `/etc/openvpn/client`)

## نکات مهم و محدودیت‌ها

1. این ZIP حاوی کلید خصوصی، گواهی، اطلاعات سرور یا اعتبارنامه واقعی شما نیست. اطلاعات واقعی باید در فرم Outbound و روی سرور امن وارد شوند.
2. SQLite در این نسخه مقدار `config_json` را رمزنگاری at-rest نمی‌کند. دیتابیس، بکاپ‌ها و دسترسی مدیر باید محافظت شوند. برای استفاده production، رمزنگاری secrets و token اختصاصی هر نود لازم است.
3. Agent در حالت `APPLY=1` برای نوشتن فایل‌ها و اجرای systemd به دسترسی مناسب نیاز دارد. آن را با دسترسی root عمومی و بدون محدودسازی سرویس اجرا نکنید؛ در استقرار نهایی از کاربر اختصاصی و sudoers محدود به unitهای لازم استفاده کنید.
4. Agent فقط Outboundهای فعال فعلی را همگام می‌کند؛ حذف یا غیرفعال‌کردن رکورد، در این نسخه سرویس‌های قبلاً ایجادشده WireGuard/OpenVPN را خودکار متوقف و پاک نمی‌کند تا از قطع ناخواسته تونل جلوگیری شود. پاک‌سازی lifecycle باید با تأیید مدیر اضافه شود.
5. Agent وضعیت اتصال شبکه، handshake WireGuard یا موفقیت احراز هویت OpenVPN را هنوز به داشبورد گزارش نمی‌کند. موفقیت systemd start الزاماً به معنی handshake/اتصال اینترنتی موفق نیست.
6. اجرای واقعی روی VPS در محیط توسعه این بسته انجام نشده است. نسخه sing-box نصب‌شده، وجود unitهای systemd و فایروال/مسیریابی سرور باید روی هر نود بررسی شود.
7. برای اعمال روی نود production، ابتدا از `/etc/sing-box/config.json`, `/etc/wireguard` و `/etc/openvpn/client` بکاپ بگیرید. تغییر DNS یا تونل ممکن است مسیر مدیریت SSH را مختل کند.


## v0.8 — Subscription page redesigns

The subscription appearance tab now includes four additional page compositions: Aurora (gradient hero layout), Terminal (technical monospace layout), Glass (glassmorphism split layout), and Paper (light invoice/editorial layout). These change the complete subscription page composition while retaining the product name MULTI-TUNNEL. Existing five themes remain available. Select a theme in the admin dashboard under «سابسکریپشن»; it is persisted in SQLite and used for all public subscription pages.


## v0.10.0 — Gold Green subscription theme
- Added the Gold Green dashboard-style subscription page inspired by the supplied reference image.
- Available to both owner-created and reseller-created subscriptions; each subscription keeps its own selected theme.
- Existing themes and subscription records remain compatible.

## نسخه 0.11.2 — لوگوی کلاسیک
- جایگزینی لوگوی قبلی با نشان کلاسیک مشکی و طلایی Multi-Tunnel.
- استفاده از یک فایل لوگوی مشترک در ورود، داشبورد، پنل نماینده و صفحات اشتراک.
- مسیر لوگو: `static/multi-tunnel-logo.png`.

## نسخه 0.11.3 — حذف سیستم پلن
- تب «پلن‌ها و تعرفه‌ها» و APIهای مربوط به آن حذف شد.
- حجم (quota) و تاریخ انقضا هنگام ساخت اشتراک مستقیماً توسط مدیر یا نماینده تعیین می‌شود.
- فیلد «نام پلن» به «عنوان / برچسب» آزاد تبدیل شد و دیگر از لیست پلن‌های ازپیش‌تعریف‌شده پر نمی‌شود.
- کنترل کامل حجم کاربران در اختیار مدیر و نمایندگان فروش است.

## نسخه 0.11.4 — لوگوی کلاسیک + تمپلت‌های جدید
- جایگزینی لوگو با نشان کلاسیک تیره و طلایی ملایم (سبک نزدیک به پاسارگارد).
- چهار قالب جدید صفحه اشتراک با چیدمان آمار متفاوت:
  - **royal**: حلقه دایره‌ای مصرف + چهار کارت آماری
  - **noir**: نوارهای افقی ترافیک/زمان/باقی‌مانده (سبک خطی)
  - **pulse**: گیج نئون دایره‌ای + متریک‌های عمودی
  - **sand**: شبکه شش‌تایی کارت‌های آماری گرم

## نسخه 0.11.5 — پیش‌نمایش قالب بدون فعال‌سازی
- مدیر و نماینده می‌توانند محیط هر قالب را بدون فعال کردن آن ببینند.
- در داشبورد مدیر روی هر کارت قالب دکمه «پیش‌نمایش» اضافه شد.
- در پنل نماینده دکمه «پیش‌نمایش قالب انتخاب‌شده» و لینک مستقیم همه قالب‌ها اضافه شد.
- مسیرها: `/admin/subscription-preview?theme=...` و `/reseller/subscription-preview?theme=...`

## نسخه 0.11.7 — قالب پیش‌فرض نماینده
- هر نماینده یک قالب پیش‌فرض مستقل از مالک دارد.
- همه اشتراک‌هایی که نماینده می‌سازد با همان قالب ساخته می‌شوند.
- انتخاب قالب از بخش «قالب پیش‌فرض من» در پنل نماینده؛ پیش‌نمایش بدون فعال‌سازی همچنان در دسترس است.

## نسخه 0.12.0 — مقیاس نود و کاربر

- SQLite: WAL، busy_timeout، cache و ایندکس‌های کلیدی
- صفحه‌بندی لیست اشتراک‌ها و نودها در داشبورد مدیر و پنل نماینده
- جلوگیری از بارگذاری نامحدود لیست‌ها در API و UI
- متغیرهای محیطی `MULTITUNNEL_PAGE_SIZE` و `MULTITUNNEL_LIST_HARD_CAP`

## نسخه 1.0.0 — موتور اشتراک و مدیریت کامل

- تولید واقعی لینک اشتراک از Inboundهای فعال: VLESS / VMess / Trojan / Shadowsocks / Hysteria2 / TUIC
- خروجی `/sub/{id}` به صورت base64 (پیش‌فرض) یا plain و مسیر اختصاصی Clash
- ذخیره `config_json` برای هر Inbound با پیش‌فرض امن (UUID/پسورد خودکار)
- مدیریت نماینده روی کانفیگ خودش: فعال/غیرفعال، ریست حجم، تمدید ۳۰ روزه، حذف
- جستجوی مشتری در داشبورد مدیر و پنل نماینده
- QR Code و لینک Clash در صفحه عمومی اشتراک
- تمدید و ریست حجم برای مدیر
- مقیاس‌پذیری نسخه ۰.۱۲ (WAL، ایندکس، صفحه‌بندی) حفظ شده است

**توجه:** این نسخه لینک کلاینت را از کاتالوگ Inbound پنل می‌سازد. برای اعمال واقعی روی هسته Xray/sing-box روی سرور، همچنان Agent و پیکربندی نود لازم است؛ اما از نظر مدیریت اشتراک و تجربه نماینده/مشتری به کلاس پاسارگارد نزدیک شده است.

## نسخه 1.1.0 — همگام‌سازی کاربر با هسته نود

- هر اشتراک `client_uuid` و `client_pass` اختصاصی دارد و لینک ساب با همان هویت ساخته می‌شود
- API جدید Agent:
  - `GET /api/nodes/{id}/desired-users`
  - `GET /api/nodes/{id}/desired-state` (outbounds + users + inbounds)
- Node Agent کاربران فعال را روی **sing-box** (inbounds با تگ `mt-in-*`) اعمال می‌کند
- پشتیبانی اختیاری **Xray** با `XRAY_CONFIG_PATH` و `MULTITUNNEL_CORE=xray|both`
- حذف/غیرفعال/اتمام حجم یا انقضا → کاربر از desired list حذف و در پول بعدی از هسته برداشته می‌شود
- `MULTITUNNEL_APPLY=0` همچنان فقط اعتبارسنجی می‌کند؛ برای اعمال واقعی `1` بگذارید
