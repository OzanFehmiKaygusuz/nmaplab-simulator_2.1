# SiberLab CLI — Ağ Keşfi & Servis Pratik Laboratuvarı (v2.1)

Saf komut satırı (CLI) tabanlı, çevrimdışı Nmap ve ağ servisleri antrenman ortamı. CTF veya bulmaca içermez; doğrudan tarama, servislere bağlanma, dosya aktarımı, log inceleme ve SQL pratiği yapmak için tasarlanmıştır.

> **Not:** Bu proje yapay zekâ desteği (AI-assisted development) ile geliştirilmiştir. Tüm hedefler ve servisler yerel olarak simüle edilir; gerçek ağ trafiği üretmez.

## Özellikler

- **Sade Terminal:** Doğrudan `root@kali:~# ` istemiyle başlar; yerel dizinde hazır `targets.txt` ve `credentials.txt` bulunur.
- **Nmap 7.95 & `tcpdump`:** `-sS`, `-sT`, `-sU`, `-sA`, `-sN/-sF/-sX`, `-sn`, `-Pn`, `-sV`, `-sC`, `-O`, `-A`, `-p`, `-p-`, `-F`, `--reason`, `--open` desteği.
- **Pratik Odaklı Servis İstemcileri:**
  - `ftp`: `ls`, `cd`, `pwd`, `get`, `put`, `mkdir`, `delete`
  - `ssh` / `telnet`: Gerçekçi loglar, yapılandırma dosyaları ve `ps`, `ss`, `grep`, `head`, `tail`, `mkdir`, `touch`, `rm`
  - `curl`: `-I`, `-k`, `-v`, HTTP/HTTPS başlıkları ve süresi dolmuş SSL sertifika testi
  - `smbclient`: `-L`, `-N`, `-U`, `ls`, `cd`, `get`, `put`
  - `psql`: `\l`, `\c`, `\dt`, `\d <tablo>`, `SELECT ... WHERE ...;`, `INSERT INTO ...;`
  - `snmpwalk` & `nc`

## Çalıştırma

```bash
python siber_lab_app.py
```

- **Windows:** `BASLAT.bat` dosyasına çift tıklayın (veya `EXE_OLUSTUR.bat` ile `dist/SiberLab.exe` üretin).
- **Testler:**
```bash
python -m unittest discover -s tests -v
```

## Lisans

[MIT](LICENSE)
