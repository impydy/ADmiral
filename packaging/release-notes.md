## ADmiral 0.8.2

### Újdonságok
- **Pendrive-ok (új menüpont):** kölcsönadtál egy pendrive-ot, és senki sem emlékszik rá? Vedd fel (bedugva beolvasható, vagy kiválasztható a gépeken már látottak közül), és az ADmiral megmutatja, melyik leltározott gépekben járt, mikor dugták be először és utoljára, és mikor húzták ki. A Windows megjegyzi a korábbi eszközöket, ezért a leltározáskor nem kell bedugva lennie. Új találatnál a program szól. Csak saját gyári sorozatszámmal rendelkező pendrive követhető.
- **USB-tárolók lap** a gép ablakában: az adott gépben járt USB-tárolók listája.
- **Felhasználók több OU-ból:** a felhasználók beolvasásánál is több OU választható, mindegyik önmagában vagy az alatta lévőkkel együtt. A Beállítások > Windows AD alatt a felhasználóknak saját beolvasási hatókörük van. Ha be van állítva, a teljes beolvasás az ezen kívüli felhasználókat kiveszi a listából, kivéve azokat, akik beléptek valamelyik gépre.

### Biztonság
- **NTLM:** ha az NTLMv2-tartalék ki van kapcsolva, az ADmiral SMB-kapcsolat előtt Kerberos-jegyet kér az adott géphez, és anélkül nem csatlakozik. Eddig a Windows ilyenkor magától NTLM-re válthatott. **Figyelem:** az a gép, amelynek nincs érvényes Kerberos-bejegyzése az AD-ben (CNAME álnév, hiányzó SPN), mostantól „No Kerberos ticket for cifs/...” hibát ad. Ilyenkor a DNS-nevet vagy az SPN-t kell javítani.
- **Bejelentkezési fájlok:** egyetlen hibás fájl már nem állítja le a többi beolvasását.

### Frissítés
Töltsd le az `ADmiral-Setup-0.8.2.exe` fájlt, és futtasd a régi verzió fölött. A beállítások és az adatok megmaradnak. Ha a közvetlenül nem elérhető gépekhez az `ADmiral-Collect.ps1` scriptet használod, mentsd el újra a programból, és cseréld ki a GPO-ban, különben azokról a gépekről nem jön pendrive-adat.

---

## ADmiral 0.8.2

### New
- **USB sticks (new menu item):** lent someone a stick and now nobody remembers? Add it (plug it in and read it, or pick it from the ones already seen) and ADmiral shows which inventoried computers it was plugged into, when it was first and last plugged in, and when it was removed. Windows remembers earlier devices, so it doesn't have to be plugged in during the scan. The program tells you when a scan finds a new trace. Only sticks with their own factory serial number can be tracked.
- **USB storage tab** in the computer window: the USB storage devices that were plugged into that computer.
- **Users from several OUs:** the user import takes several OUs too, each either on its own or with everything below it. Users have their own read scope under Settings > Windows AD. When set, a full import removes users outside it from the list, except those who logged on to a computer.

### Security
- **NTLM:** with the NTLMv2 fallback off, ADmiral asks for a Kerberos ticket for the computer before an SMB connection and doesn't connect without one. Until now Windows could switch to NTLM on its own here. **Note:** a computer with no valid Kerberos entry in AD (a CNAME alias, a missing SPN) now gives a "No Kerberos ticket for cifs/..." error. Fix its DNS name or SPN.
- **Logon files:** a single bad file no longer stops the others from being read.

### Updating
Download `ADmiral-Setup-0.8.2.exe` and run it over the old version. Your settings and data are kept. If you use the `ADmiral-Collect.ps1` script for computers that can't be reached directly, save it again from the program and replace it in the GPO, otherwise no USB data comes from those computers.

Check `SHA256SUMS.txt` if you want to verify the download.
