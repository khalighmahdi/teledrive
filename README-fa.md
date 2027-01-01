# TeleDrive — راهنمای فارسی

ذخیره‌سازی شخصی امن روی تلگرام؛ اول لینوکس/Arch.
سازنده: **Mahdi Khaligh**

فایل‌ها روی دستگاه شما رمز می‌شوند (XChaCha20-Poly1305) و بعد داخل
کانال خصوصی خودتان در تلگرام آپلود می‌شوند. سرور واسط و تله‌متری
ندارد؛ تلگرام فقط تکه‌های رمز‌شده با نام تصادفی می‌بیند.

> ⚠️ تنها نسخه هیچ فایلی را اینجا نگه ندارید. برای TeleDrive حتماً
> از **حساب تلگرام جدا با تأیید دومرحله‌ای** استفاده کنید.

## نصب روی Arch

```bash
git clone https://github.com/khalighmahdi/teledrive
cd teledrive
./install-arch.sh
```

## شروع

```bash
teledrive init        # رمز انتخاب کنید؛ عبارت ۲۴ کلمه‌ای را آفلاین بنویسید
teledrive login       # api_id و api_hash از my.telegram.org/apps
teledrive put ~/file.pdf /docs/
teledrive sync        # آپلود به تلگرام
teledrive mount ~/TeleDrive   # مثل پوشه عادی استفاده کنید
teledrive gui         # رابط گرافیکی محلی
```

دستورها: `ls` فهرست، `get` دانلود/رمزگشایی، `mkdir` پوشه،
`rm` حذف، `mv` جابه‌جایی، `pull` گرفتن از تلگرام،
`verify` بررسی سلامت، `status` وضعیت، `doctor` بررسی محیط.

همگام‌سازی خودکار هر ۱۵ دقیقه (اختیاری):

```bash
systemctl --user enable --now teledrive-sync.timer
```
