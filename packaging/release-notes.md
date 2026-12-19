## ADmiral 0.8.0

### Teljesen új felület
Az ADmiral ablakát az alapoktól újraírtuk. Eddig HTML oldalak futottak egy beágyazott böngészőben (Microsoft Edge WebView2), mostantól az ablak natív, [Avalonia](https://avaloniaui.net) alapú. Minden oldal megvan, ami eddig is volt, csak gyorsabb és egyszerűbb lett mögötte a működés.
- **Nincs többé WebView2:** nem kell telepíteni a Runtime-ot, és megszűnt a 0.7.x ismert hibája is: az ablak akkor is elindul, ha normál felhasználóként vagy bejelentkezve, és az UAC-ablakban másik, rendszergazdai fiókot adsz meg.
- **Nincs helyi webszerver:** az ablak közvetlenül hívja a programot, nincs helyi port és nincs token, amit más felhasználó vagy egy weboldal elérhetne.
- Saját címsor Windowson, világos és sötét téma. Ha a videokártya miatt gond van a rajzolással, a `--software` kapcsolóval szoftveresen is rajzol.

### Újdonságok
- **Hardver:** lemezállapot (SMART, kopás), akkumulátor kopása, a gép kora (a beírt vásárlási dátumból, vagy a BIOS dátumából becsülve; virtuális gépeknél nem), garancia vége, és egy lista a cserére érett gépekről.
- **Gép részletei:** az automatikusan induló programok, a nem Microsoftos ütemezett feladatok és a gép tanúsítványai, a hamarosan lejárók kiemelve.
- **Eltávolítás:** a Szoftverek listából programot is el lehet távolítani a gépekről.
- **Karbantartási ablakok:** a telepítések és az eltávolítások ütemezhetők (egyszer, naponta, hetente vagy havonta).
- **Gyorskeresés:** `Ctrl+K` bárhol, gépre, felhasználóra, programra, nyomtatóra vagy oldalra ugrik. A gyakran használt eszközkereséseket el lehet menteni az Eszközök oldalon.
- **Riportok e-mailben:** gépek, hardver, szoftverek, sérülékenységek vagy a legutóbbi telepítések XLSX vagy PDF mellékletként, naponta, hetente vagy havonta, a saját SMTP szerveren keresztül (Beállítások > E-mail, tesztlevéllel). A jelszó titkosítva tárolódik, és titkosítatlan kapcsolaton soha nem megy ki.
- Szebb naptár mindkét témában, és ha egy listában csak egy gép van, a görgetősáv már nem takarja el.

### Megszűnt
- **A böngészős felület és az `admiral serve` parancs:** az ablak mindent tud, ami ott volt.
- **A szinkronizálás több ADmiral példány között:** a régi beállításai a következő mentéskor törlődnek, a telepítő pedig eltávolítja a hozzá tartozó tűzfalszabályt.

### Frissítés
Töltsd le az `ADmiral-Setup-0.8.0.exe` fájlt, és futtasd a régi verzió fölött. A beállítások és az adatok megmaradnak, a régi ablak fájljait a telepítő eltávolítja. A WebView2 Runtime-hoz nem nyúl, mert azt más programok is használhatják.

---

## ADmiral 0.8.0

### A whole new window
ADmiral's window was rewritten from scratch. Until now it was HTML pages in an embedded browser (Microsoft Edge WebView2); now it's a native window built on [Avalonia](https://avaloniaui.net). Every page you had is still there, it's just quicker and a lot simpler under the hood.
- **No more WebView2:** there's no runtime to install, and the known 0.7.x problem is gone too: the window starts even when you're signed in as a standard user and enter another (administrator) account in the UAC prompt.
- **No local web server:** the window calls the program directly. There's no local port and no token for other users or web pages to reach.
- Its own title bar on Windows, light and dark theme. If the graphics card causes drawing trouble, `--software` draws without it.

### New
- **Hardware:** disk health (SMART, wear), battery wear, the machine's age (from the purchase date you type in, or a guess from the BIOS date; not for virtual machines), warranty end, and a list of the machines due for replacement.
- **Computer details:** what starts by itself, non-Microsoft scheduled tasks and the machine certificates, with the ones about to expire flagged.
- **Uninstall:** programs can be removed from machines right from the Software list.
- **Maintenance windows:** deployments and uninstalls can be scheduled (once, daily, weekly or monthly).
- **Quick search:** press `Ctrl+K` anywhere to jump to a computer, user, program, printer or page. Device searches you use a lot can be saved on the Devices page.
- **Reports by e-mail:** computers, hardware, software, vulnerabilities or recent deployments as an XLSX or PDF attachment, daily, weekly or monthly, through your own SMTP server (Settings > E-mail, with a test mail). The password is stored encrypted and never goes out over a clear-text connection.
- A nicer calendar in both themes, and a list with a single computer is no longer covered by the scroll bar.

### Removed
- **The browser UI and the `admiral serve` command:** the window does everything they did.
- **Sync between ADmiral instances:** its old settings are dropped at the next save, and the installer removes its firewall rule.

### Updating
Download `ADmiral-Setup-0.8.0.exe` and run it over the old version. Your settings and data are kept, and the installer cleans up the old window's files. It leaves the WebView2 Runtime alone, since other programs may use it.

Check `SHA256SUMS.txt` if you want to verify the download.
