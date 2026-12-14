## ADmiral 0.7.4

### Javítások
- **Ablak indítása:** ha a Microsoft Edge WebView2 nem tudja használni a saját profilmappáját („nem tud olvasási és írási műveleteket végezni…”, majd „Katasztrofális hiba”), az ADmiral most másik mappával próbálkozik (az adatmappában egy csak a felhasználóé, majd a temp mappa), és csak akkor áll le, ha egyik sem működik.
- **Érthetőbb hibaüzenet:** nem írja tévesen, hogy hiányzik a WebView2 Runtime; felsorolja a kipróbált mappákat és a teendőket.
- **Napló:** ilyen hibánál részletes diagnosztika kerül a naplóba (fiók, jogosultság, mappa tulajdonosa és írhatósága, futó msedgewebview2 folyamatok).
- **Anonimizált naplócsomag:** egy fiók és a profilmappája (C:\Users\…) ugyanazt a kódot kapja, a SID-ek is kódolva, de összeköthetően jelennek meg; a beépített nevek (BUILTIN, NT AUTHORITY) olvashatók maradnak.

### Frissítés
Töltsd le az `ADmiral-Setup-0.7.4.exe` fájlt, és futtasd a régi verzió fölött. A beállítások és az adatok megmaradnak.

---

## ADmiral 0.7.4

### Fixes
- **Window start-up:** when Microsoft Edge WebView2 can't use its profile folder ("can't read and write to its data directory", then "Catastrophic failure"), ADmiral now tries another folder (a per-user one in the data folder, then the temp folder) and only gives up when none works.
- **Clearer error:** it no longer claims the WebView2 Runtime is missing; it lists the folders tried and what to do.
- **Log:** such a failure writes detailed diagnostics (account, elevation, folder owner and write access, running msedgewebview2 processes).
- **Anonymized log package:** an account and its profile folder (C:\Users\…) get the same token, SIDs are hashed but still linkable, built-in names (BUILTIN, NT AUTHORITY) stay readable.

### Updating
Download `ADmiral-Setup-0.7.4.exe` and run it over the old version. Your settings and data are kept.

Check `SHA256SUMS.txt` if you want to verify the download.
