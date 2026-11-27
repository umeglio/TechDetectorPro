# Changelog

Autore: Umberto Meglio · realizzato con il supporto di Claude di Anthropic

## 2.4.1
- Geolocalizzazione anche negli strumenti a riga di comando:
  - nuovo `tools/geo-lookup.sh`: posizione e hosting di nomi o IP (paese, città, coordinate, ASN, provider, tipo, region cloud AWS/Google), `--self` per la macchina stessa, `--csv` per elenchi; solo bash, curl e awk (`jq` facoltativo);
  - `php-exposure-scan.sh --geo`: posizione e hosting di ogni sito sotto il risultato PHP;
  - `php-vuln-check.sh --geo`: IP pubblico, posizione e provider del server; in `--csv` sette colonne in più per l'inventario.
- Anche qui la geolocalizzazione parte solo con `--geo` e invia a ipwho.is soltanto l'IP; elenchi AWS e Google in cache settimanale in `~/.cache/techdetector`.

## 2.4.0
- **Posizione e hosting del server** (scheda Server): paese, città, regione, coordinate con mappa, fuso orario, ASN e organizzazione dell'IP; provider riconosciuto (Aruba, Register.it, Seeweb, AWS, Microsoft Azure, Google Cloud, OVHcloud, Hetzner, DigitalOcean, Oracle, IBM, Alibaba, IONOS, Cloudflare, Akamai, Fastly…) e tipo (cloud pubblico, hosting, CDN, operatore).
- **Region cloud** per AWS e Google Cloud dagli elenchi IP ufficiali, scaricati al massimo una volta a settimana e confrontati in locale; avviso quando l'IP è di una CDN.
- Privacy: la geolocalizzazione parte solo su richiesta (pulsante «📍 Localizza server», con opzione «fallo sempre») e invia a ipwho.is soltanto l'IP del server. Il provider compare anche tra le tecnologie.
- Testi tradotti nelle 12 lingue; screenshot `geo-hosting.png` in italiano e inglese; sito e README aggiornati.

## 2.3.2
- Testi del popup e paragrafi del sito in **miraFONT Text**, il nuovo taglio da lettura di miraFONT (stessa matrice, proporzioni da testo). miraFONT Spline resta per titoli, schede ed etichette; versioni e CVE in monospaziato.
- Screenshot rigenerati.

## 2.3.1
- Leggibilità del popup: miraFONT resta per titolo, schede, intestazioni ed etichette di gravità; testi lunghi, numeri e codici CVE usano caratteri di sistema pensati per la lettura a piccole dimensioni.
- Badge numerici (es. il conteggio sulla scheda Sicurezza) centrati con flexbox, indipendenti dalle metriche verticali del font.
- Screenshot rigenerati.

## 2.3.0
- **12 lingue**: English, 中文, हिन्दी, Español, Français, العربية, বাংলা, Português, Русский, 日本語, Deutsch, Italiano. La lingua segue quella del browser e si cambia dal menu del popup; l'arabo è visualizzato da destra a sinistra. Tradotti anche i controlli di sicurezza, gli avvisi CVE e la ricerca della versione PHP.
- Nome e descrizione dell'estensione tradotti (`_locales/`) per Chrome Web Store ed Edge Add-ons.
- Popup nella palette miraNTIS con il font miraFONT (CC0) incluso nell'estensione, tema scuro e chiaro.
- Screenshot in italiano e in inglese (`screenshots/it/`, `screenshots/en/`); il sito mostra quelli della lingua scelta.

## 2.2.1
- Database, cache, linguaggi e web server trovati solo come parola nel testo della pagina vengono scartati (es. "Redis" elencato in una dashboard di monitoraggio).
- Riconoscimento di **miraCACHE** da qualsiasi header (`X-Cache`, `Via`…).
- Richiesta di controllo per i siti catch-all, che non vengono più scambiati per siti PHP.
- Icona sorgente `icons/icon.svg` e script `tools/build-icons.sh` e `tools/build-zip.sh`: nessuna dipendenza da Python.
- README riscritto in italiano e inglese, organizzato per funzione.
- Corretto Google Publisher Tag: "googletag" compare anche in "googletagmanager", quindi ogni sito con Tag Manager risultava avere GPT.
- Screenshot rigenerati con la versione 2.2.1.
- Pagina di presentazione per GitHub Pages (`index.html`, italiano/inglese, stile miraFONT e palette miraNTIS).
- Icona ridisegnata nei colori miraNTIS: fondo blu notte, parentesi verde acqua, lente chiara.

## 2.2.0
- Regole di rilevamento basate su prove tecniche: PWA (manifest + service worker attivo), Firebase (SDK reale), Google Analytics (ID reali), Integral Ad Science, Open Graph, Webpack, Next.js.
- Distribuzione Linux stimata dal banner del server, con avviso per le release fuori supporto, e rilevamento delle pagine di default.
- Regole **PHP2Shell**: CVE-2026-109618, CVE-2026-109619, CVE-2026-115560.
- Strumenti `tools/php-exposure-scan.sh` e `tools/php-vuln-check.sh`.

## 2.1.1
- Corretto il falso positivo PHP: prima bastava la parola "php" nella pagina.
- Riconoscimento di Next.js App Router e dei backend non PHP ("PHP non utilizzato").
- Regola CVE-2025-55182 (React2Shell) per Next.js; dettaglio sui motivi di una CSP debole.

## 2.1.0
- Individuazione della versione PHP su quattro livelli, con fonte e affidabilità.

## 2.0.0
- Lettura degli header HTTP tramite service worker: versioni di Apache, nginx, IIS, PHP, OpenSSL, ASP.NET, Tomcat.
- Versioni reali delle librerie JavaScript, voto di sicurezza A–F, regole CVE/EOL.
- Popup a quattro schede con tema chiaro/scuro, export JSON, icone 16/32/48/128.

## 1.0
- Prima versione: rilevamento delle tecnologie dalla pagina.
