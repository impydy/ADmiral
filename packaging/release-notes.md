## ADmiral 0.8.1

### Újdonságok
- **Több OU beolvasása:** az AD-beolvasás ablakában több OU is kiválasztható. Mindegyiknél megadható, hogy csak magát az OU-t olvassa be, vagy az alatta lévőket is. A kiválasztottakat be lehet olvasni, vagy el lehet menteni **gyűjteményként**. Utóbbi egy dinamikus gyűjtemény, amire a szkennelés, az ütemezés és a telepítés irányítható, és az OU-ba később bekerülő gépek automatikusan benne lesznek.
- **Beolvasási hatókör:** a Beállítások > Windows AD alatt megadható, mely OU-kból olvassa be a gépeket a program. Ha be van állítva, a teljes beolvasás csak ezekből olvas, az ezen kívül eső gépek pedig kikerülnek a programból. Üresen hagyva a teljes tartományt olvassa, mint eddig.
- **Leállítás csak ha a lánc kapcsolta be:** a telepítési lánc leállítás-lépésénél új jelölőnégyzet van. Bekapcsolva csak akkor áll le a gép, ha ugyanennek a futásnak egy Wake on LAN lépése kapcsolta be. A már eleve bekapcsolt gép bekapcsolva marad. Az ütemezett feladatokra is érvényes, mert azok a láncot futtatják.
- A Windows AD beállításainál a „Kapcsolat tesztelése” gomb feljebb került, rögtön a kapcsolati mezők alá.

### Javítások
- **Telepítések:** új telepítés indítása után az alsó lista (a gépek állapota) nem frissült, és ismétlődő hibaüzenet jelent meg („already has a visual parent”), amíg másik oldalra, majd vissza nem váltottál.

### Frissítés
Töltsd le az `ADmiral-Setup-0.8.1.exe` fájlt, és futtasd a régi verzió fölött. A beállítások és az adatok megmaradnak.

---

## ADmiral 0.8.1

### New
- **Several OUs in the AD import:** the AD import window now takes several OUs, each either on its own or with everything below it. Import just those, or **save them as a collection**: a dynamic collection that scans, schedules and deployments can target, and computers that later land in those OUs are in it automatically.
- **Read scope:** under Settings > Windows AD you can pick which OUs computers are read from. When set, a full import reads only those, and computers outside them are removed from the program. Left empty, the whole domain is read as before.
- **Shut down only if the chain woke it:** the shutdown step of a chain has a new checkbox. When ticked, the computer is shut down only if a wake on LAN step of the same run turned it on. One that was already on stays on. This works for scheduled tasks too, since they run the chain.
- In the Windows AD settings, the connection test moved up, right below the connection fields.

### Fixes
- **Deployments:** after starting a new deployment, the lower list (each computer's state) didn't update and a repeating error ("already has a visual parent") showed until you switched to another page and back.

### Updating
Download `ADmiral-Setup-0.8.1.exe` and run it over the old version. Your settings and data are kept.

Check `SHA256SUMS.txt` if you want to verify the download.
