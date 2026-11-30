## ADmiral 0.7.2

### Újdonságok
- **Konfig- és kulcsfájlok másolása:** a másolás lépés a célmappát a meghajtó gyökerétől végig ellenőrzi (nem lehet junction, rendszergazda a tulajdonosa, más nem törölheti és nem jogosíthatja át). A fájl ideiglenes néven kerül a helyére, hash-ellenőrzés után. Új opciók: „csak rendszergazdák” hozzáférés (plusz egy olvasó fiók), meglévő fájl cseréje vagy megtartása, mentés `.admiral-bak` néven, és a Windows mappa / profilok csak külön engedéllyel. Az útvonal kezdődhet `{ProgramFiles}`, `{ProgramFilesX86}` vagy `{ProgramData}` taggal.
- **Titkos fájlok a csomagkönyvtárban:** kulcs, jelszó vagy licenc titkosítva (DPAPI) tárolódik, csak küldéskor fejtődik vissza, csak titkosított SMB-kapcsolaton megy át, és a gépen csak a rendszergazdák (és a megadott olvasó) érik el.
- **Üzenetküldés:** előzmények (szöveg, gépek, eredmény gépenként), betöltés és újraküldés. A megőrzött üzenetek száma a Beállításokban állítható. A kijelölés az oldal elhagyásakor és küldés után alaphelyzetbe áll.
- **Telepítések:** a még sorban álló gépek egyenként vagy egyszerre megszakíthatók; ami már elindult, végigfut. A megszakított gépeket az „ismétlés” újra futtatja.

### Biztonság
- A törlés lépés is ellenőrzi a mappákat, és csak fájlt töröl.
- A mentés nem másol át egy odacsempészett hard linket.
- Meglévő fájlt csak akkor hagy meg, ha rendszergazdáé, ott, ahol mások is létrehozhatnak fájlt.
- Az üzenet-előzmények hibaszövegei a naplóhoz hasonlóan redaktálva tárolódnak.

### Frissítés
Töltsd le az `ADmiral-Setup-0.7.2.exe` fájlt, és futtasd a régi verzió fölött. A beállítások és az adatok megmaradnak.

---

## ADmiral 0.7.2

### New
- **Copying config and key files:** the copy step checks the destination folder from the drive root down (no junctions, owned by an admin, nobody else can delete or re-permission it). The file goes in under a temporary name and is hash-checked before it's put in place. New options: "administrators only" access (plus one reader), replace or keep an existing file, backup as `.admiral-bak`, and the Windows folder / profiles only when allowed. Paths can start with `{ProgramFiles}`, `{ProgramFilesX86}` or `{ProgramData}`.
- **Secret files in the package library:** keys, passwords or licences are stored encrypted (DPAPI), decrypted only to be sent, sent only over an encrypted SMB connection, and readable on the machine by admins (and the reader you name) only.
- **Send message:** a history (text, computers, outcome on each) with load and send again. Set how many to keep in Settings. The selection resets when you leave the page and after sending.
- **Deployments:** computers still queued can be cancelled one by one or all at once; started ones run to the end. "Repeat" runs the cancelled ones again.

### Security
- The delete step checks the folders too and only ever deletes a file.
- A backup never copies a planted hard link.
- An existing file is only kept if an admin owns it, where others can create files.
- Error texts in the message history are redacted like the logs.

### Updating
Download `ADmiral-Setup-0.7.2.exe` and run it over the old version. Your settings and data are kept.

Check `SHA256SUMS.txt` if you want to verify the download.
