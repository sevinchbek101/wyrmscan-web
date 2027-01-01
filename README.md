# Wyrmscan Web

Wyrmscan'ning kichik web versiyasi. Buyruqni brauzerda yozasiz, AI agent (Google Gemini) nmap va web tekshiruvlarini o'zi tanlab ishlatadi va o'zbek tilida hisobot beradi.

## Imkoniyatlar
- 🔍 `nmap_scan` — ochiq portlar va servislarni aniqlash (nmap)
- 🧪 `web_param_check` — XSS va LFI tekshiruvi
- 🧭 `idor_check` — raqamli parametrlarda IDOR tekshiruvi
- 🔐 `admin_panel_check` — ochiq admin panel va standart parollar
- 🛡️ Whitelist — agent faqat `targets.json` dagi saytlarni tekshiradi (web sahifadan qo'shish/o'chirish mumkin)
- 📋 Audit log — barcha harakatlar `audit_log.jsonl` ga yoziladi (maxfiy ma'lumotlar yashiriladi)
- 💬 Jonli chat — agent qadamlari va natijalari sahifada darhol ko'rinadi

## O'rnatish
```bash
git clone <repo-url>
cd wyrmscan-web
python3 -m venv venv
./venv/bin/pip install -r requirements.txt
```

`nmap` tizimda o'rnatilgan bo'lishi kerak:
```bash
sudo apt install nmap
```

## Sozlash
`.env.example` faylini `.env` ga nusxalab, Gemini API kalitini yozing. Bepul kalit: https://aistudio.google.com
```
GEMINI_API_KEY=sizning_kalitingiz
```
Modelni o'zgartirish (ixtiyoriy): `GEMINI_MODEL=gemini-3.8-flash`

## Ishga tushirish
```bash
./venv/bin/python app.py
```
Brauzerda `http://localhost:3000` ni oching.

## Foydalanish
1. Chap panelda "Ruxsat etilgan targetlar" ro'yxatiga saytni qo'shing (masalan `example.com` yoki `localhost:8080`).
2. Chatga buyruq yozing, masalan:
   - `example.com saytidagi ochiq portlarni top`
   - `localhost:8080 dagi zaifliklarni top`
3. Agent qaysi vositani ishlatishni o'zi tanlaydi, natijani o'qib, keyingi qadamni oladi va oxirida hisobot beradi.

## Eslatma
⚠️ **Faqat ruxsat berilgan saytlarni tekshiring. Ruxsatsiz skanerlash qonunga zid.**
Bepul Gemini tarifida Google so'rovlarni mahsulotini yaxshilash uchun ishlatishi mumkin. Maxfiy mijoz ma'lumotlari uchun ishlatmang.

## Litsenziya
MIT
