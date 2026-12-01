---
layout: page
title: Sobre mi pedigree
permalink: /about/
weight: 3
---

<style>
  .quick-index { 
    margin: 32px 0; 
    padding: 24px; 
    background: var(--surface); 
    border: 1px solid var(--line); 
    border-radius: var(--radius-card); 
    text-align: center; 
  }
  .quick-index p { 
    margin: 0 0 12px; 
    font-family: var(--font-ui); 
    font-weight: 700; 
    color: var(--ink); 
    font-size: 18px; 
  }
  .quick-index a { 
    color: var(--ink) !important; 
    text-decoration: none !important; 
    font-family: var(--font-ui); 
    font-weight: 500; 
    transition: color 0.2s ease; 
  }
  .quick-index a:hover { 
    color: var(--accent) !important; 
  }
</style>

<p align="center">
  <img src="https://avatars.githubusercontent.com/u/54067582?v=4" alt="m3n0sd0n4ld" width="140" style="border-radius: 50%; box-shadow: 0 0 0 4px var(--accent-soft); object-fit: cover;">
</p>

<h2 align="center">$> {{ site.author.name }} (M3n0sD0n4ld)</h2>

> Gaditano 100% (50% "Gadi" y 50% "tano"). Más de 10 años como técnico informático y servicio técnico en microelectrónica. 12 años jugando con tecnología Industrial. Apasionado de la Ciberseguridad y retos de hacking. Actualmente trabajando en Seguridad Ofensiva.

<div class="quick-index" markdown="1">
**Índice rápido:**

[🛠️ Herramientas](#-mickey-herramientas) | [🏆 CVEs](#-cves) | [🐞 Exploits](#-exploits) | [📝 Artículos y Eventos](#-artículos-y-eventos) | [📚 Viejos Writeups](#-viejos-artículos)
</div>

---

## 🛠️ Mickey-Herramientas

1. **[at0m](https://github.com/m3n0sd0n4ld/at0m):** Escáner automatizado de inyección de prompts y vulnerabilidades en modelos de lenguaje grande (LLM), integrado con Burp Suite y una extensión para el navegador, que auto-genera prompts para detectar las 10 principales vulnerabilidades de los LLM según OWASP.
2. **[uCVE](https://github.com/m3n0sd0n4ld/uCVE):** Herramienta escrita en GO que permite extraer CVE's relacionados con un determinado software y versión, obteniendo un informe en formato HTML con el resultado y/o exportándolo al informe de pentesting.
3. **[GooFuzz](https://github.com/m3n0sd0n4ld/GooFuzz):** Herramienta para realizar fuzzing con un enfoque OSINT, consiguiendo enumerar directorios, archivos, subdominios o parámetros sin dejar evidencias en el servidor del objetivo y mediante búsquedas avanzadas en Google (Google Dorking).
4. **[uDork](https://github.com/m3n0sd0n4ld/uDork):** Script escrito en Bash Scripting que utiliza técnicas avanzadas de búsqueda en Google para obtener información sensible en archivos o directorios, encontrar dispositivos IoT, detectar versiones de aplicaciones web... *(Descontinuada)*.
5. **[uNominaCracker](https://github.com/m3n0sd0n4ld/uNominaCracker):** Se trata de un script escrito en Python que realiza fuerza bruta en los ficheros ZIP con nóminas de los trabajadores mediante el uso de su DNI.

---

## 🌐 Aportes a la comunidad

- [OWASP - RSQL Injection](https://owasp.org/www-community/attacks/RSQL_Injection)
- [Hacktricks - RSQL Injection](https://book.hacktricks.wiki/en/pentesting-web/rsql-injection.html?highlight=rsql)

---

## 🐞 Exploits

- [WordPress 5.7 - 'Media Library' XML External Entity Injection (XXE) (Authenticated) - CVE-2021-29447](https://www.exploit-db.com/exploits/50304)
- [SUDO - CVE-2021-3156 (Checker)](https://github.com/m3n0sd0n4ld/CVE-Exploits/tree/main/CVE-2021-3156)
- [Strapi < 3.0.0-beta.17.7 (Authenticated) - CVE-2019-19609](https://www.exploit-db.com/exploits/50238)
- [Simple Image Gallery System 1.0 - SQL Injection (Time-Based blind)](https://m3n0sd0n4ld.github.io/patoHackventuras/simple-image-gallery-system-10-sql)
- [Company's Recruitment Management System 1.0 - Remote Readable Administrator Credentials](https://m3n0sd0n4ld.github.io/patoHackventuras/companys-recruitment-management-system)

---

## 🏆 CVEs

<details markdown="1">
<summary>👉 Lista completa de CVEs</summary>

- [1millionbot Millie Chatbot - Prompt Injection (CVE-2026-4399)](https://nvd.nist.gov/vuln/detail/CVE-2026-4399)
- [1millionbot Millie Chatbot - Insecure Direct Object Reference (IDOR) (CVE-2026-4400)](https://nvd.nist.gov/vuln/detail/CVE-2026-4400)
- [HiJiffy Chatbot - Incorrect authorization (CVE-2026-4262)](https://nvd.nist.gov/vuln/detail/CVE-2026-4262)
- [HiJiffy Chatbot - Incorrect authorization (CVE-2026-4263)](https://nvd.nist.gov/vuln/detail/CVE-2026-4263)
- [CanalDenuncia.app - Improper Access Control (CVE-2025-41111)](https://nvd.nist.gov/vuln/detail/CVE-2025-41111)
- [CanalDenuncia.app - Improper Access Control (CVE-2025-41112)](https://nvd.nist.gov/vuln/detail/CVE-2025-41112)
- [CanalDenuncia.app - Improper Access Control (CVE-2025-41113)](https://nvd.nist.gov/vuln/detail/CVE-2025-41113)
- [CanalDenuncia.app - Improper Access Control (CVE-2025-41114)](https://nvd.nist.gov/vuln/detail/CVE-2025-41114)
- [CanalDenuncia.app - Improper Access Control (CVE-2025-41135)](https://nvd.nist.gov/vuln/detail/CVE-2025-41135)
- [CanalDenuncia.app - Improper Access Control (CVE-2025-41136)](https://nvd.nist.gov/vuln/detail/CVE-2025-41136)
- [CanalDenuncia.app - Improper Access Control (CVE-2025-41137)](https://nvd.nist.gov/vuln/detail/CVE-2025-41137)
- [CanalDenuncia.app - Improper Access Control (CVE-2025-41138)](https://nvd.nist.gov/vuln/detail/CVE-2025-41138)
- [CanalDenuncia.app - Improper Access Control (CVE-2025-41139)](https://nvd.nist.gov/vuln/detail/CVE-2025-41139)
- [CanalDenuncia.app - Improper Access Control (CVE-2025-41140)](https://nvd.nist.gov/vuln/detail/CVE-2025-41140)
- [CanalDenuncia.app - Improper Access Control (CVE-2025-41141)](https://nvd.nist.gov/vuln/detail/CVE-2025-41141)
- [CanalDenuncia.app - Improper Access Control (CVE-2025-41142)](https://nvd.nist.gov/vuln/detail/CVE-2025-41142)
- [CanalDenuncia.app - Improper Access Control (CVE-2025-41143)](https://nvd.nist.gov/vuln/detail/CVE-2025-41143)
- [CanalDenuncia.app - Improper Access Control (CVE-2025-41144)](https://nvd.nist.gov/vuln/detail/CVE-2025-41144)
- [CanalDenuncia.app - Improper Access Control (CVE-2025-41145)](https://nvd.nist.gov/vuln/detail/CVE-2025-41145)
- [TESI - Gandia Integra Total - Path Traversal (CVE-2025-41073)](https://nvd.nist.gov/vuln/detail/CVE-2025-41073)
- [TESI - Gandia Integra Total - SQL Injection (Unauthenticated) (CVE-2025-41370)](https://nvd.nist.gov/vuln/detail/CVE-2025-41370)
- [TESI - Gandia Integra Total - SQL Injection (Unauthenticated) (CVE-2025-41371)](https://nvd.nist.gov/vuln/detail/CVE-2025-41371)
- [TESI - Gandia Integra Total - SQL Injection (Authenticated) (CVE-2025-41372)](https://nvd.nist.gov/vuln/detail/CVE-2025-41372)
- [TESI - Gandia Integra Total - SQL Injection (Authenticated) (CVE-2025-41373)](https://nvd.nist.gov/vuln/detail/CVE-2025-41373)
- [TESI - Gandia Integra Total - SQL Injection (Authenticated) (CVE-2025-41374)](https://nvd.nist.gov/vuln/detail/CVE-2025-41374)
- [TESI - Gandia Integra Total - SQL Injection (Authenticated) (CVE-2025-41375)](https://nvd.nist.gov/vuln/detail/CVE-2025-41375)
- [TESI - Gandia Integra Total - SQL Injection (Authenticated) (CVE-2025-41376)](https://nvd.nist.gov/vuln/detail/CVE-2025-41376)
- [TESI - Gandia Integra Total - SQL Injection (Authenticated) (CVE-2025-41377)](https://nvd.nist.gov/vuln/detail/CVE-2025-41377)
- [Bookgy - Cross-Site Scripting (XSS) (CVE-2025-40615)](https://nvd.nist.gov/vuln/detail/CVE-2025-40615)
- [Bookgy - Cross-Site Scripting (XSS) (CVE-2025-40616)](https://nvd.nist.gov/vuln/detail/CVE-2025-40616)
- [Bookgy - SQL Injection (CVE-2025-40617)](https://nvd.nist.gov/vuln/detail/CVE-2025-40617)
- [Bookgy - SQL Injection (CVE-2025-40618)](https://nvd.nist.gov/vuln/detail/CVE-2025-40618)
- [Bookgy - Improper Access Control (CVE-2025-40619)](https://nvd.nist.gov/vuln/detail/CVE-2025-40619)
- [Aidex <= 1.7 - LLM06: Sensitive Information Disclosure (CVE-2025-3578)](https://nvd.nist.gov/vuln/detail/CVE-2025-3578)
- [Aidex <= 1.7 - LLM01: Prompt Injection (RCE) (CVE-2025-3579)](https://nvd.nist.gov/vuln/detail/CVE-2025-3579)
- [EmbedAI - Inadequate Access Control Vulnerability (CVE-2025-0739)](https://nvd.nist.gov/vuln/detail/CVE-2025-0739)
- [EmbedAI - Insecure Direct Object Reference (CVE-2025-0740)](https://nvd.nist.gov/vuln/detail/CVE-2025-0740)
- [EmbedAI - Insecure Direct Object Reference (CVE-2025-0741)](https://nvd.nist.gov/vuln/detail/CVE-2025-0741)
- [EmbedAI - Insecure Direct Object Reference (CVE-2025-0742)](https://nvd.nist.gov/vuln/detail/CVE-2025-0742)
- [EmbedAI - Insecure Direct Object Reference (CVE-2025-0743)](https://nvd.nist.gov/vuln/detail/CVE-2025-0743)
- [EmbedAI - Broken Access Control & Fraud (CVE-2025-0744)](https://nvd.nist.gov/vuln/detail/CVE-2025-0744)
- [EmbedAI - Insecure Direct Object Reference (CVE-2025-0745)](https://nvd.nist.gov/vuln/detail/CVE-2025-0745)
- [EmbedAI - Reflected Cross-Site Scripting (XSS) (CVE-2025-0746)](https://nvd.nist.gov/vuln/detail/CVE-2025-0746)
- [EmbedAI - Stored Cross-Site Scripting (XSS) (CVE-2025-0747)](https://nvd.nist.gov/vuln/detail/CVE-2025-0747)
- [Beta10 - Inadequate access control (CVE-2025-0637)](https://nvd.nist.gov/vuln/detail/CVE-2025-0637)
- [Pluck CMS v.4.7.18 - Local File Inclusion unauthenticated (CVE-2024-9405)](https://nvd.nist.gov/vuln/detail/CVE-2024-9405)
- [MESbook - Server-Side Request Forgery (SSRF) (CVE-2024-6424)](https://nvd.nist.gov/vuln/detail/CVE-2024-6424)
- [MESbook - Incorrect Provision of Specified Functionality (CVE-2024-6425)](https://nvd.nist.gov/vuln/detail/CVE-2024-6425)
- [MESbook - Exposure of Sensitive Information (CVE-2024-6426)](https://nvd.nist.gov/vuln/detail/CVE-2024-6426)
- [MESbook - Uncontrolled Resource Consumption (CVE-2024-6427)](https://nvd.nist.gov/vuln/detail/CVE-2024-6427)
- [Astrotalks - SQL Injection (CVE-2024-5523)](https://nvd.nist.gov/vuln/detail/CVE-2024-5523)
- [Astrotalks - Improper Access Control (CVE-2024-5524)](https://nvd.nist.gov/vuln/detail/CVE-2024-5524)
- [Astrotalks - Privilege Escalation (CVE-2024-5525)](https://nvd.nist.gov/vuln/detail/CVE-2024-5525)
- [HubBank - Unrestricted Upload to Remote Code Execution (CVE-2024-4306)](https://nvd.nist.gov/vuln/detail/CVE-2024-4306)
- [HubBank - SQL Injection (CVE-2024-4307)](https://nvd.nist.gov/vuln/detail/CVE-2024-4307)
- [HubBank - SQL Injection (CVE-2024-4308)](https://nvd.nist.gov/vuln/detail/CVE-2024-4308)
- [HubBank - SQL Injection (CVE-2024-4309)](https://nvd.nist.gov/vuln/detail/CVE-2024-4309)
- [HubBank - Cross-site Scripting (XSS) (CVE-2024-4310)](https://nvd.nist.gov/vuln/detail/CVE-2024-4310)
- [Router FAST3686 V2 Vodafone/Sagemcom - Insufficient session timeout (CVE-2024-1623)](https://www.incibe.es/en/incibe-cert/notices/aviso/insufficient-session-timeout-vulnerability-sagemcom-router)
- [Moodle LMS - Improper Access Control (CVE-2024-1439)](https://nvd.nist.gov/vuln/detail/CVE-2024-1439)
- [Devklan's Alma Blog - Improper Access Control (CVE-2024-1144)](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-1144)
- [Devklan's Alma Blog - User Enumeration (CVE-2024-1145)](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-1145)
- [Devklan's Alma Blog - Cross-Site Scripting (CVE-2024-1146)](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-1146)
- [Amazing Little Poll - Authentication Bypass (CVE-2023-6768)](https://www.incibe.es/en/incibe-cert/notices/aviso/multiple-vulnerabilities-amazing-little-poll)
- [Amazin Little Poll - Stored Cross-Site Scripting (CVE-2023-6769)](https://www.incibe.es/en/incibe-cert/notices/aviso/multiple-vulnerabilities-amazing-little-poll)
- [ZKTeco ZEM800 - Insecure Direct Object Reference (CVE-2023-4587)](https://www.incibe.es/en/incibe-cert/notices/aviso/insecure-direct-object-reference-zkteco-zem800)
- [SLiMS - Server-Side Request Forgery (CVE-2023-3744)](https://www.incibe.es/en/incibe-cert/notices/aviso/server-side-request-forgery-slims)
- [HelpDezk Community - Improper Authorization (CVE-2023-3037)](https://www.incibe.es/incibe-cert/alerta-temprana/avisos/multiples-vulnerabilidades-en-helpdezk-community)
- [HelpDezk Community - SQL Injection (CVE-2023-3039)](https://www.incibe.es/incibe-cert/alerta-temprana/avisos/multiples-vulnerabilidades-en-helpdezk-community)
- [Jorani - SQL Injection (CVE-2023-2681)](https://m3n0sd0n4ld.github.io/patoHackventuras/cve-2023-2681)
- [Grav <= 1.7.44 - Stored XSS (Authenticated) (CVE-2023-31506)](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-31506)
- [Schlix CMS v2.2.8-1 - Remote Code Execution (CVE-2023-31505)](https://m3n0sd0n4ld.github.io/patoHackventuras/cve-2023-31505)
- [Scada-LTS - Privilege escalation (CVE-2022-41976)](https://m3n0sd0n4ld.github.io/patoHackventuras/cve-2022-41976)

</details>

---

## 📝 Artículos y Eventos

<details markdown="1">
<summary>👉 Artículos externos</summary>

- [PenTest Magazine: Open-Source Pentesting Toolkit](https://pentestmag.com/product/pentest-open-source-pentesting-toolkit/)
- [Company's Recruitment Management System 1.0 - Remote Readable Administrator Credentials](https://m3n0sd0n4ld.github.io/patoHackventuras/companys-recruitment-management-system)
- [GooFuzz: la herramienta para la enumeración de directorios y ficheros de forma pasiva](https://www.hackplayers.com/2022/06/goofuzz-tool-enum-pasiva.html)
- [Cracking of payroll files](https://www.linkedin.com/pulse/cracking-ficheros-de-n%C3%B3minas-david-ut%C3%B3n-amaya/)
- [CTF: Aprende «hacking» jugando](https://www.sothis.tech/capture-the-flag-aprende-hacking-jugando/)
- [Por el router muere el pez](https://www.sothis.tech/por-el-router-muere-el-pez/)
- [Ciberataques físicos: cuando el peligro está en un USB](https://www.sothis.tech/sistemas-de-control-industrial/)
- [Black Fraude: cómo evitar las estafas en rebajas](https://www.sothis.tech/black-fraude-como-evitar-las-estafas-en-rebajas/)
- [El Coronavirus, una excusa más para los ciberdelincuentes](https://www.sothis.tech/ciberseguridad-aplicada-al-coronavirus/)
- [Red Segura: Ciberseguridad aplicada al Coronavirus](https://www.redseguridad.com/especialidades-tic/activos-de-informacion/ciberseguridad-aplicada-al-coronavirus_20200402.html/amp/)

</details>

<details markdown="1">
<summary>👉 Eventos y ponencias</summary>

- [Interview: Digitalización industrial en CCI (Centro de Ciberseguridad Industrial)](https://vimeo.com/431392473)
- [Conference: Voz de la industria sobre la integración de Redes IT/OT - Ciberseguridad Industrial](https://t.co/dXTbGuI56n?amp=1)
- [Conference: uDork - Google Hacking Tool - Hack&Beers Remake vol 5](https://t.co/ZlkglPYsvN?amp=1)
- [Conference: uDork - Google Hacking Tool v2.0 - BitUP 2020](https://youtu.be/zzcUdmpo6ow)
- [Conference: Ingeniería social: Ataque silencioso - 8punto8 Regional Sur - 2021 con **MMontesDias**](https://www.youtube.com/watch?v=CHqRl13AW3U)
- [Conference: MailDay - Hackterriza como puedas - BitUP 2021](https://youtu.be/efpL9KAW3Fo?t=33410)
- [Conference: IES Rafael Alberti (Cádiz) - IoT Pentesting - 2022](https://youtu.be/K1lTgYDF4lE)
- [Conference: GooFuzz - Securiters Twitch- 2022](https://www.twitch.tv/videos/1517579986)

</details>

---

## 📚 Viejos artículos (Writeups)

<details markdown="1">
<summary>👉 Writeups de HackTheBox</summary>

| Name | Level | OS | Tags |
| :--- | :---: | :---: | :---: |
| [Resolute](https://github.com/m3n0sd0n4ld/writeups/blob/master/pdfs/Resolute%20-%20hackthebox.pdf) | `Medium` | `Windows` | `#smb #evil-winrm #password-spray` |
| [Monteverde](https://www.hackingarticles.in/hack-the-box-monteverde-walkthrough) | `Medium` | `Windows` | `#enum4linux #powershell #AzureAD` |
| [Sauna](https://www.hackingarticles.in/hackthebox-sauna-walkthrough/) | `Easy` | `Windows` | `#GetNPUsers #mimikatz #winPEAS` |
| [Conceal](https://www.hackingarticles.in/conceal-hackthebox-walkthrough/) | `Hard` | `Windows` | `#snmp #ike-scan #strongswan` |
| [Omni](https://www.hackingarticles.in/omni-hackthebox-walkthrough/) | `Easy` | `Windows` | `#IoT #SirepRAT.py #WDP` |
| [Mango](https://www.hackingarticles.in/mango-hackthebox-walkthrough/) | `Medium` | `Linux` | `#NoSQL #script #SUID #jjs #java` |
| [Bastard](https://www.hackingarticles.in/bastard-hackthebox-walkthrough/) | `Medium` | `Windows` | `#Drupal #RCE` |
| [Forest](https://www.hackingarticles.in/forest-hackthebox-walkthrough/) | `Easy` | `Windows` | `#Exchange #Secretsdump` |
| [Doctor](https://www.hackingarticles.in/doctor-hackthebox-walkthrough/) | `Easy` | `Linux` | `#SSTI #RCE #Splunk` |
| [Chaos](https://www.hackingarticles.in/chaos-hackthebox-walkthrough/) | `Medium` | `Linux` | `#WP #Roundcube #Firefox` |

</details>

<details markdown="1">
<summary>👉 Writeups de TryHackMe</summary>

| Name | Level | OS | Tags |
| :--- | :---: | :---: | :---: |
| [Relevant](https://www.hackingarticles.in/relevant-tryhackme-walkthrough/) | `Medium` | `Windows` | `#smb #cmdasp` |
| [Startup](https://www.hackingarticles.in/startup-tryhackme-walkthrough/) | `Easy` | `Linux` | `#wireshark #cron #gobuster` |
| [Internal](https://www.hackingarticles.in/internal-tryhackme-walkthrough/) | `Hard` | `Linux` | `#WP #Jenkins` |
| [Revenge](https://www.hackingarticles.in/revenge-tryhackme-walkthrough) | `Medium` | `Linux` | `#sqlmap #sudo #systemctl` |
| [0day](https://www.hackingarticles.in/0day-tryhackme-walkthrough) | `Medium` | `Linux` | `#shellshock #overlays` |
| [Ghizer](https://www.hackingarticles.in/ghizer-tryhackme-walkthrough) | `Medium` | `Linux` | `#debug #RCE #Limesurvey #ghidra` |
| [Iron Corp](https://www.hackingarticles.in/iron-corp-tryhackme-walkthrough) | `Hard` | `Windows` | `#hydra #dig #SSRF #ACL` |

</details>

<details markdown="1">
<summary>👉 Writeups de VulnHub</summary>

| Name | Level | OS | Tags |
| :--- | :---: | :---: | :---: |
| [VulnUni](https://github.com/m3n0sd0n4ld/writeups/blob/master/pdfs/VulnUni%20-%20vulnhub.pdf) | `Medium` | `Linux` | `#eClass #SQLi #DirtyCow` |
| [Recon:1](https://github.com/m3n0sd0n4ld/writeups/blob/master/pdfs/Recon-1%20-%20vulnhub.pdf) | `Easy` | `Linux` | `#WP #SUDO #gdb` |
| [CK-00](https://github.com/m3n0sd0n4ld/writeups/blob/master/pdfs/CK-00%20-%20vulnhub.pdf) | `Easy` | `Linux` | `#WP #SUDO #scp` |
| [DevRandom CTF: 1.1](https://github.com/m3n0sd0n4ld/writeups/blob/master/pdfs/DevRandom%20CTF%201.1-%20vulnhub.pdf) | `Easy` | `Linux` | `#LFI #RCE #apache #poison #SUDO #dpkg` |
| [Victim: 1](https://github.com/m3n0sd0n4ld/writeups/blob/master/pdfs/Victim-1%20-%20vulnhub.pdf) | `Medium` | `Linux` | `#Bolt #WebFS #wpa #wifi #SUID #nohup` |
| [Zion: 1](https://github.com/m3n0sd0n4ld/writeups/blob/master/pdfs/Zion-1%20-%20vulnhub.pdf) | `Medium` | `Linux` | `#SSH #SUDO #cp` |
| [Death Star: 1](https://github.com/m3n0sd0n4ld/writeups/blob/master/pdfs/Death%20Star-1%20-%20vulnhub.pdf) | `Medium` | `Linux` | `#UDP #steghide #knockport #lib.so.6` |
| [Tre: 1](https://github.com/m3n0sd0n4ld/writeups/blob/master/pdfs/Tre-1%20-%20vulnhub.pdf) | `Medium` | `Linux` | `#adminer #mantisBT #SUDO #shutdown` |
| [Seppuku: 1](https://github.com/m3n0sd0n4ld/writeups/blob/master/pdfs/Seppuku-1%20-%20vulnhub.pdf) | `Hard` | `Linux` | `#webconsole #smb #SUDO #ln` |
| [CengBox: 2](https://github.com/m3n0sd0n4ld/writeups/blob/master/pdfs/CengBox-2%20-%20vulnhub.pdf) | `Medium` | `Linux` | `#GilaCMS #SUDO #scripts` |
| [HA: Natraj](https://www.hackingarticles.in/ha-natraj-vulnhub-walkthrough/) | `Medium` | `Linux` | `#LFI #SSH #RCE #poison #SUDO #nmap` |
| [Glasgow Smile: 1.1](https://www.hackingarticles.in/glasgow-smile-1-1-vulnhub-walkthrough/) | `Medium` | `Linux` | `#joomla #cron` |
| [GitRoot: 1](https://www.hackingarticles.in/gitroot-1-vulnhub-walkthrough/) | `Medium` | `Linux` | `#git #SUDO` |
| [eLection: 1](https://www.hackingarticles.in/election-1-vulnhub-walkthorugh/) | `Medium` | `Linux` | `#eLection #OSINT #SQLi #` |
| [Sunset: decoy](https://www.hackingarticles.in/sunset-decoy-vulnhub-walkthrough/) | `Easy` | `Linux` | `#zip #john #chkrootkit` |
| [CyberSploit: 1](https://www.hackingarticles.in/cybersploit-1-vulnhub-walkthrough/) | `Easy` | `Linux` | `#crypto #overlays` |
| [Pwned: 1](https://www.hackingarticles.in/pwned-1-vulnhub-walkthorugh/) | `Easy` | `Linux` | `#SSH #group #docker` |
| [BlackRose: 1](https://www.hackingarticles.in/blackrose-1-vulnhub-walkthrough/) | `Hard` | `Linux` | `#byPass #PHP #strcmp #id.so #reversing #ghidra #waf` |
| [GreenOptic: 1](https://www.hackingarticles.in/greenoptic-1-vulnhub-walkthrough/) | `Hard` | `Linux` | `#LFI #wireshark #group` |
| [Presidential: 1](https://www.hackingarticles.in/presidential-1-vulnhub-walkthrough/) | `Hard` | `Linux` | `#LFI #RCE #phpmyadmin #capabilities #tar` |
| [Tomato: 1](https://www.hackingarticles.in/tomato-1-vulnhub-walkthrough/) | `Medium` | `Linux` | `#LFI #poison #RCE #ssh #log #CVE-2017-16995` |
| [Sunset: Midninght](https://www.hackingarticles.in/sunset-midnight-vulnhub-walkthrough/) | `Medium` | `Linux` | `#WP #SUID #status #path #service` |
| [Sunset: Twilight](https://www.hackingarticles.in/sunset-twilight-vulnhub-walkthrough/) | `Medium` | `Linux` | `#PHPF1 #shadow #file` |
| [Chili: 1](https://www.hackingarticles.in/chili-1-vulnhub-walkthrough/) | `Easy` | `Linux` | `#FTP #write #abuse #passwd` |
| [Cewlkid: 1](https://www.hackingarticles.in/cewlkid-1-vulnhub-walkthrough/) | `Medium` | `Linux` | `#SitemagicCMS #fileupload #cron #SUDO` |
| [Durian: 1](https://www.hackingarticles.in/durian-1-vulnhub-walkthrough/) | `Hard` | `Linux` | `#LFI #RCE #log #poison #capabilities #gdb` |
| [Relevant: 1](https://www.hackingarticles.in/relevant-1-vulnhub-walkthrough/) | `Medium` | `Linux` | `#WP #nmap #scripts #plugins #wp-file-manager #RCE #SUDO #node` |
| [Powergrid: 1.0.1](https://www.hackingarticles.in/powergrid-1-0-1-vulnhub-walkthrough/) | `Hard` | `Linux` | `#Roundcube #RCE #PGP #Rsync #pivoting #SSH` |
| [Insanity: 1](https://www.hackingarticles.in/insanity-1-vulnhub-walkthrough/) | `Hard` | `Linux` | `#wireshark #SQLi #SquirrelMail #Firefox` |
| [Tempus Fugit: 3](https://www.hackingarticles.in/tempus-fugit-3-vulnhub-walkthrough/) | `Hard` | `Linux` | `#SSTI #SQLite #Processwire #OPT #Google #reversing #abuse #binary` |
| [KB-Vulns: 3](https://www.hackingarticles.in/kb-vuln-3-vulnhub-walkthrough/) | `Easy` | `Linux` | `#smb #SiteMagicCMS #SETUID #systemctl` |
| [Cybox: 1](https://www.hackingarticles.in/cybox-1-vulnhub-walkthrough/) | `Medium` | `Linux` | `#LFI #RCE #Apache #poison #SETUID #uncommon` |

</details>

<details markdown="1">
<summary>👉 Writeups de UAM</summary>

| Name | Level | OS | Tags |
| :--- | :---: | :---: | :---: |
| [El coche fantástico](https://github.com/m3n0sd0n4ld/writeups/blob/master/pdfs/UAM%20-%20El%20coche%20fant%C3%A1stico%20-%20Episodio%201.pdf) | `Easy` | `Linux` | `#web #waf #xor #RCE` |

</details>