// Long-form explanations, one bundle per language.
//
// **Why not in the UI translations?** Translation files hold short labels; a page of prose per
// step would bury them. The docs are content, not chrome: they are written, reviewed and changed
// like an article, so they live here — one module, one structure, every language side by side.
// Nothing here is generated; a missing language falls back to English.

export type DocLocaleId = 'en' | 'de' | 'fr' | 'es' | 'american_revolutioneers';

/** Which card a step belongs to. The order is the reading order of the app. */
export type DocStepId = 'entropy' | 'mnemonic' | 'derivation' | 'ecdh' | 'backup';

export interface DocSection {
  readonly heading: string;
  readonly paragraphs: readonly string[];
  /** Optional list under the paragraphs — used where a table would be too much. */
  readonly bullets?: readonly string[];
}

export interface DocStep {
  readonly id: DocStepId;
  /** The label of the disclosure. A question answers "why should I open this?". */
  readonly summary: string;
  readonly sections: readonly DocSection[];
}

export interface DocBundle {
  /** Heading of the documentation page. */
  readonly title: string;
  /** One lead sentence under the heading — what the page is for. */
  readonly intro: string;
  /** Way back to the generator, for the page header. */
  readonly backLabel: string;
  /** Heading of the section list (the sticky column). */
  readonly tocLabel: string;
  readonly steps: readonly DocStep[];
}

const en: DocBundle = {
  title: 'Documentation',
  intro: 'What this app does, step by step — from 128 random bits to an address only the other side can recompute.',
  backLabel: 'Back to the generator',
  tocLabel: 'On this page',
  steps: [
    {
      id: 'entropy',
      summary: 'Where the randomness comes from',
      sections: [
        {
          heading: 'Bits, not words',
          paragraphs: [
            'Everything starts as raw bits: the app asks the operating system for 128 to 256 random bits (`crypto.getRandomValues` in the browser, `OsRng` in the desktop shell). The word count only decides how many — 128 bit become 12 words, 160 → 15, 192 → 18, 224 → 21, 256 → 24.',
            'Those bits are the secret. The words are a second, readable form of the same number: nothing is added by writing them down, and nothing is lost.',
          ],
        },
        {
          heading: 'Why 128 bits are enough',
          paragraphs: [
            '128 bits describe 2^128 possibilities, roughly 3.4 × 10^38. Walking through that space stays hopeless even with every computer on earth, so 256 bits is not "safer" in a way you could ever observe — it only makes the phrase longer. Pick the length by how you intend to keep the phrase, not by fear.',
          ],
        },
        {
          heading: 'When you do not trust the machine',
          paragraphs: [
            'A generator is only as good as its source. That is why the app also accepts entropy you produce yourself, and why it shows the raw bytes it used — so the phrase can be checked against a second implementation.',
          ],
          bullets: [
            'System — the operating system source, right for almost everybody.',
            'Dice / coin — auditable: the throws themselves are the entropy.',
            'Hex — reuse entropy you already trust.',
            'Pointer — mixes your mouse movement into the pool.',
          ],
        },
      ],
    },
    {
      id: 'mnemonic',
      summary: 'Why twelve words mean 128 bits',
      sections: [
        {
          heading: 'Checksum first',
          paragraphs: [
            'BIP-39 takes the SHA-256 of the entropy and appends its first ENT/32 bits — 4 bits for 128 bits of entropy. That is 132 bits, which divide into exactly twelve groups of eleven.',
          ],
        },
        {
          heading: 'Eleven bits per word',
          paragraphs: [
            'Each group of eleven bits is a number from 0 to 2047 and points at one word of a fixed list of 2048. The list is sorted and every word is unique within its first four letters, so a slip of the pen usually shows and a half-remembered word can be completed.',
          ],
          bullets: [
            '12 words = 132 bit = 128 bit entropy + 4 bit checksum',
            '24 words = 264 bit = 256 bit entropy + 8 bit checksum',
            'the last word carries part of the checksum, so it is not free to choose',
          ],
        },
        {
          heading: 'What "checksum valid" means',
          paragraphs: [
            'The app recomputes the checksum after every edit. A wrong word usually breaks it — but one random twelve-word phrase in sixteen passes by luck, so the line is a guard against typos, not proof of anything.',
          ],
        },
        {
          heading: 'The optional passphrase',
          paragraphs: [
            'BIP-39 allows a second, freely chosen passphrase. It is not stored and not part of the words: the same twelve words with another passphrase are a completely different wallet. Two consequences: writing it next to the words cancels its purpose, and losing it loses the wallet.',
          ],
        },
      ],
    },
    {
      id: 'derivation',
      summary: 'Why a path, and what it does',
      sections: [
        {
          heading: 'One seed, many keys',
          paragraphs: [
            "BIP-32 turns the phrase into a master seed (PBKDF2-HMAC-SHA512, 2048 rounds) and from there into a tree: every node can produce 2^31 normal and 2^31 hardened children. A path is the address of one node — `m/0'/3'/7` is the eighth child of the fourth child of the first hardened child.",
          ],
        },
        {
          heading: 'Hardened or not',
          paragraphs: [
            "A hardened child (`'` or `h`) is computed from the private key, so an xpub can never reproduce it. A normal child can be computed from the public key alone — that is what lets a watch-only machine see incoming payments without being able to spend them. Rule of thumb: hardened for the account levels, normal for the addresses below.",
          ],
        },
        {
          heading: 'A path is structure, not security',
          paragraphs: [
            "No path is stronger than another; the tree is not a maze. Paths exist so two wallets find the same key, and so one key can be reserved per purpose: one branch for receiving, one for change, one for a feature. Standards encode that — `m/44'/0'/0'/0/i` in BIP-44, `m/1'/1'/` for the ECDH identity in 0o.",
          ],
        },
        {
          heading: 'Brackets and key origin',
          paragraphs: [
            'The 0o wallet writes both branches at once: `m/0/[0:0;1:0]` means the external and the internal child of the same account. In bracket mode this app derives exactly those keys and shows which one an address came from.',
            'The `[73c5da0a/0/0]` next to an address is a key origin: four bytes of the master key hash plus the path. It names the seed, not the person — two cards from the same phrase share it, which is how a wallet recognises its own backup.',
          ],
        },
        {
          heading: 'The last step: the address',
          paragraphs: [
            'A public key becomes an address by hashing it (HASH160) and wrapping the result in Base58Check with a version byte — `1…` on mainnet, `m…`/`n…` on testnet. The address is not the key: it is the lock, and the key is what opens it.',
          ],
        },
      ],
    },
    {
      id: 'ecdh',
      summary: 'Why payments use ECDH instead of one address',
      sections: [
        {
          heading: 'The problem with a fixed address',
          paragraphs: [
            'A static payment address is a public label: everyone who ever paid you can watch every later payment to it. A business cannot hand out the same address to every customer and still claim the invoices are unrelated.',
          ],
        },
        {
          heading: 'A secret only the two sides know',
          paragraphs: [
            'Elliptic-curve Diffie-Hellman gives two parties the same point without ever sending it: our private key times their public key equals their private key times our public key. From that point both derive the same tweak, add it to their own identity key and land on the same payment key — while only the receiver holds a private key that can spend.',
          ],
        },
        {
          heading: 'BRC-42: the invoice is the derivation material',
          paragraphs: [
            'BRC-42 formalises this: HMAC-SHA256(shared secret, invoice number) becomes the tweak, and the payment key is identity key + tweak. Change the invoice number and the address changes; the counterparty can always recompute it, an outsider cannot.',
          ],
        },
        {
          heading: 'BRC-29: a shape for the invoice',
          paragraphs: [
            'BRC-29 fixes what that number looks like: `2-<security level>-<protocol>-<prefix> <suffix>`. The level is a wallet permission rule, not a strength — 0 = no permissions, 1 = once per protocol, 2 = fresh consent per counterparty (the usual choice for payments). The protocol id names the application (`3241645161d8` is paymail). Both sit inside the hashed string, so the other side must use the same ones or the addresses differ silently.',
          ],
        },
        {
          heading: 'Our own convention — why both are shown',
          paragraphs: [
            'The 0o wallet and its paymail service hash `prefix/suffix` without a wrapper. Same keys, same arithmetic, different string — and therefore a different address. This app shows both formats side by side so a recovery never ends with "right keys, wrong address".',
          ],
        },
        {
          heading: 'The identity comes from a profile path',
          paragraphs: [
            "The identity the card derives with is not card 2's key: it lives at a BRC-157 profile path, `pki/<branch>'/<profile>'/` — and `pki/0'/0'/` is the identity the 0o wallet publishes through paymail. The field in the card head takes that path; Enter or the chevron commits it, and an empty field closes the card again. `pki/` on its own is the master key — the root of the namespace, not a profile.",
          ],
        },
        {
          heading: 'The suffix as an index',
          paragraphs: [
            'If the suffix is a counter, the invoice number is the only thing separating one payment from the next. Seed, identity path, counterparty key and prefix are then enough to rebuild every address of a range — which is what the suffix scan does, without broadcasting anything. A suffix that is not a number (an older envelope carries `alice/status/123/[0]`, where the page is still in the suffix) names no slot, so the scan shows no nonce address for it. A suffix in index form — `[7]` or a bare `7` — is shorthand for the child at that index: the invoice carries its Base58 address, never the brackets.',
          ],
        },
        {
          heading: 'One optional segment: the true random string',
          paragraphs: [
            'The invoice can carry one more segment behind the suffix: `prefix/suffix/<random>`. It is off by default and adds nothing while it is off. The random (16 bytes from the CSPRNG) makes an address unique even when prefix and suffix repeat, but it cannot be enumerated: lose the value and the address is gone.',
            'There is deliberately no fourth string known only to us. The tweak is `HMAC(shared secret, invoice)`, and the invoice is the only input both sides can build — a value only one side knows would derive two different addresses. Withholding it on purpose is worse than useless: the recipient then cannot derive the spending key, so the coins are locked until the holder releases it. That is custody, not privacy.',
            'Changing any building block — prefix, suffix or the random value — produces a different address at once, and nothing warns you. That is why the complete invoice is shown next to every result: it is the only record that lets you, or the other side, rebuild the address later. Keep it with the payment.',
          ],
        },
        {
          heading: 'What it cannot do',
          paragraphs: [
            'ECDH does not confirm a payment. It derives an address; whether coins arrived is a question for the chain. This app never talks to a node — it only computes, which is why it works offline.',
          ],
        },
      ],
    },
    {
      id: 'backup',
      summary: 'What the JSON file is for',
      sections: [
        {
          heading: 'Two formats, two purposes',
          paragraphs: [
            'HD contains the phrase and the xprv: everything needed to restore and to spend. Treat the file exactly like the cash it gives access to.',
            'Watch-only contains only the extended public key and the derived addresses — enough to watch, not enough to spend, and therefore safe to keep on a machine that is online all day.',
          ],
        },
        {
          heading: 'What is not in it',
          paragraphs: [
            'The BIP-39 passphrase is never written. Without it an HD backup of a passphrase-protected wallet restores an empty wallet — the reason the app repeats that sentence.',
          ],
        },
        {
          heading: 'A document, not a vault',
          paragraphs: [
            'The file is plain JSON on purpose: it is meant to be read, printed, compared and archived by other tools. For everyday storage the 0o ecosystem uses the encrypted card format instead (AES-256-GCM, one PBKDF2 pass per session). This export is the emergency copy, not the daily one.',
          ],
        },
        {
          heading: 'Getting a backup back in',
          paragraphs: [
            'A file comes back in three ways: paste its text into the field, open it with the picker, or drop it onto the window. Dropping is the same gesture the 0o welcome page and 1o Studio accept.',
            'An HD file restores the phrase, the path and the network; a watch-only file carries no phrase, so it is shown but nothing can be derived from it. The form is filled when you press “Use this backup” — after a drop into an empty form it is filled at once.',
          ],
        },
      ],
    },
  ],
};

const de: DocBundle = {
  title: 'Dokumentation',
  intro:
    'Was dieses Programm tut, Schritt für Schritt — von 128 Zufallsbits bis zu einer Adresse, die nur die Gegenseite nachrechnen kann.',
  backLabel: 'Zurück zum Generator',
  tocLabel: 'Auf dieser Seite',
  steps: [
    {
      id: 'entropy',
      summary: 'Woher die Zufälligkeit kommt',
      sections: [
        {
          heading: 'Bits, nicht Wörter',
          paragraphs: [
            'Alles beginnt als rohe Bits: das Programm fragt das Betriebssystem nach 128 bis 256 Zufallsbits (`crypto.getRandomValues` im Browser, `OsRng` in der Desktop-Hülle). Die Wortzahl entscheidet nur, wie viele es sind — 128 Bit ergeben 12 Wörter, 160 → 15, 192 → 18, 224 → 21, 256 → 24.',
            'Diese Bits sind das Geheimnis. Die Wörter sind eine zweite, lesbare Form derselben Zahl: durch das Aufschreiben kommt nichts hinzu, und es geht nichts verloren.',
          ],
        },
        {
          heading: 'Warum 128 Bit reichen',
          paragraphs: [
            '128 Bit beschreiben 2^128 Möglichkeiten, rund 3,4 × 10^38. Diesen Raum abzulaufen bleibt aussichtslos, auch mit jedem Computer der Erde; 256 Bit ist nicht „sicherer“ auf eine Weise, die man je beobachten könnte — es macht nur die Wortliste länger. Die Länge wählt man danach, wie man die Wörter aufbewahren will, nicht aus Angst.',
          ],
        },
        {
          heading: 'Wenn du der Maschine nicht traust',
          paragraphs: [
            'Ein Generator ist nur so gut wie seine Quelle. Darum nimmt das Programm auch Zufall an, den du selbst erzeugst — und darum zeigt es die rohen Bytes, die es benutzt hat: so lässt sich die Wortliste gegen eine zweite Implementierung prüfen.',
          ],
          bullets: [
            'System — die Quelle des Betriebssystems, richtig für fast alle.',
            'Würfel / Münze — nachprüfbar: die Würfe selbst sind der Zufall.',
            'Hex — Zufall weiterverwenden, dem du schon vertraust.',
            'Mauszeiger — mischt deine Mausbewegung in den Vorrat.',
          ],
        },
      ],
    },
    {
      id: 'mnemonic',
      summary: 'Warum zwölf Wörter 128 Bit bedeuten',
      sections: [
        {
          heading: 'Zuerst die Prüfsumme',
          paragraphs: [
            'BIP-39 nimmt den SHA-256 der Entropie und hängt die ersten ENT/32 Bit an — bei 128 Bit Entropie sind das 4 Bit. Damit sind es 132 Bit, und die ergeben genau zwölf Gruppen zu elf Bit.',
          ],
        },
        {
          heading: 'Elf Bit pro Wort',
          paragraphs: [
            'Jede Elf-Bit-Gruppe ist eine Zahl von 0 bis 2047 und zeigt auf ein Wort einer festen Liste mit 2048 Einträgen. Die Liste ist sortiert, und jedes Wort ist in seinen ersten vier Buchstaben eindeutig — ein Schreibfehler fällt deshalb meist auf, und ein halb erinnertes Wort lässt sich ergänzen.',
          ],
          bullets: [
            '12 Wörter = 132 Bit = 128 Bit Entropie + 4 Bit Prüfsumme',
            '24 Wörter = 264 Bit = 256 Bit Entropie + 8 Bit Prüfsumme',
            'das letzte Wort trägt einen Teil der Prüfsumme, ist also nicht frei wählbar',
          ],
        },
        {
          heading: 'Was „Prüfsumme gültig“ heißt',
          paragraphs: [
            'Das Programm rechnet die Prüfsumme nach jeder Änderung neu. Ein falsches Wort zerstört sie meist — aber jede sechzehnte zufällige Zwölf-Wort-Folge besteht sie aus Glück. Die Zeile ist also ein Schutz gegen Tippfehler, kein Beweis.',
          ],
        },
        {
          heading: 'Die optionale Passphrase',
          paragraphs: [
            'BIP-39 erlaubt eine zweite, frei gewählte Passphrase. Sie wird nirgends gespeichert und gehört nicht zu den Wörtern: dieselben zwölf Wörter mit einer anderen Passphrase sind eine völlig andere Wallet. Zwei Folgen: neben den Wörtern notiert hebt sie ihren Zweck auf, und wer sie verliert, verliert die Wallet.',
          ],
        },
      ],
    },
    {
      id: 'derivation',
      summary: 'Wozu ein Pfad, und was er tut',
      sections: [
        {
          heading: 'Ein Seed, viele Schlüssel',
          paragraphs: [
            "BIP-32 macht aus der Wortfolge einen Master-Seed (PBKDF2-HMAC-SHA512, 2048 Runden) und daraus einen Baum: jeder Knoten kann 2^31 normale und 2^31 gehärtete Kinder erzeugen. Ein Pfad ist die Adresse eines Knotens — `m/0'/3'/7` ist das achte Kind des vierten Kindes des ersten gehärteten Kindes.",
          ],
        },
        {
          heading: 'Gehärtet oder nicht',
          paragraphs: [
            "Ein gehärtetes Kind (`'` oder `h`) wird aus dem privaten Schlüssel gerechnet, ein xpub kann es nie nachbilden. Ein normales Kind lässt sich allein aus dem öffentlichen Schlüssel berechnen — genau das erlaubt einer Watch-only-Maschine, eingehende Zahlungen zu sehen, ohne ausgeben zu können. Faustregel: gehärtet für die Kontoebenen, normal für die Adressen darunter.",
          ],
        },
        {
          heading: 'Ein Pfad ist Struktur, keine Sicherheit',
          paragraphs: [
            "Kein Pfad ist stärker als ein anderer; der Baum ist kein Labyrinth. Pfade gibt es, damit zwei Wallets denselben Schlüssel finden — und damit man pro Zweck einen Schlüssel reservieren kann: ein Zweig zum Empfangen, einer für Wechselgeld, einer für ein bestimmtes Feature. Standards halten das fest: `m/44'/0'/0'/0/i` in BIP-44, `m/1'/1'/` für die ECDH-Identität in 0o.",
          ],
        },
        {
          heading: 'Klammern und Key-Origin',
          paragraphs: [
            'Die 0o-Wallet schreibt beide Zweige auf einmal: `m/0/[0:0;1:0]` meint das externe und das interne Kind desselben Kontos. Im Klammer-Modus leitet dieses Programm genau diese Schlüssel ab und zeigt, von welchem eine Adresse stammt.',
            'Das `[73c5da0a/0/0]` neben einer Adresse ist ein Key-Origin: vier Bytes des Master-Key-Hashes plus Pfad. Er benennt den Seed, nicht die Person — zwei Karten aus derselben Wortfolge teilen ihn, und daran erkennt eine Wallet ihr eigenes Backup.',
          ],
        },
        {
          heading: 'Der letzte Schritt: die Adresse',
          paragraphs: [
            'Aus einem öffentlichen Schlüssel wird eine Adresse, indem man ihn hasht (HASH160) und das Ergebnis in Base58Check mit einem Versionsbyte packt — `1…` auf Mainnet, `m…`/`n…` auf Testnet. Die Adresse ist nicht der Schlüssel: sie ist das Schloss, der Schlüssel öffnet es.',
          ],
        },
      ],
    },
    {
      id: 'ecdh',
      summary: 'Warum Zahlungen ECDH nutzen statt einer Adresse',
      sections: [
        {
          heading: 'Das Problem mit der festen Adresse',
          paragraphs: [
            'Eine statische Zahlungsadresse ist ein öffentliches Etikett: jeder, der je an sie gezahlt hat, sieht jede spätere Zahlung darauf. Ein Geschäft kann nicht jedem Kunden dieselbe Adresse geben und trotzdem behaupten, die Rechnungen hingen nicht zusammen.',
          ],
        },
        {
          heading: 'Ein Geheimnis, das nur beide kennen',
          paragraphs: [
            'Elliptic-Curve-Diffie-Hellman gibt zwei Seiten denselben Punkt, ohne ihn je zu verschicken: unser privater Schlüssel mal ihr öffentlicher ergibt dasselbe wie ihr privater mal unser öffentlicher. Aus diesem Punkt leiten beide denselben Tweak ab, addieren ihn zu ihrem eigenen Identitätsschlüssel und landen auf demselben Zahlungsschlüssel — während nur der Empfänger einen privaten Schlüssel besitzt, der ausgeben kann.',
          ],
        },
        {
          heading: 'BRC-42: die Rechnung ist das Ableitungsmaterial',
          paragraphs: [
            'BRC-42 fasst das zusammen: HMAC-SHA256(geteiltes Geheimnis, Rechnungsnummer) wird der Tweak, und der Zahlungsschlüssel ist Identitätsschlüssel + Tweak. Ändert sich die Rechnungsnummer, ändert sich die Adresse; der Gegenpart kann sie immer nachrechnen, ein Außenstehender nicht.',
          ],
        },
        {
          heading: 'BRC-29: eine Form für die Rechnungsnummer',
          paragraphs: [
            'BRC-29 legt fest, wie diese Nummer aussieht: `2-<Security Level>-<Protocol>-<Prefix> <Suffix>`. Das Level ist eine Berechtigungsregel der Wallet, keine Stärke — 0 = keine Berechtigungen, 1 = einmal pro Protokoll, 2 = neue Zustimmung je Gegenpart (die übliche Wahl für Zahlungen). Die Protocol-Id benennt die Anwendung (`3241645161d8` ist Paymail). Beides steckt in der gehashten Zeichenkette: die andere Seite muss dieselben Werte nutzen, sonst weichen die Adressen still voneinander ab.',
          ],
        },
        {
          heading: 'Unsere eigene Konvention — warum beide zu sehen sind',
          paragraphs: [
            'Die 0o-Wallet und ihr Paymail-Dienst hashen `prefix/suffix` ohne Hülle. Gleiche Schlüssel, gleiche Rechnung, andere Zeichenkette — und damit eine andere Adresse. Dieses Programm zeigt beide Formate nebeneinander, damit eine Wiederherstellung nicht bei „richtige Schlüssel, falsche Adresse“ endet.',
          ],
        },
        {
          heading: 'Die Identität kommt aus einem Profil-Pfad',
          paragraphs: [
            "Die Identität, mit der die Karte rechnet, ist nicht der Schlüssel von Karte 2: sie liegt auf einem BRC-157-Profil-Pfad `pki/<Zweig>'/<Profil>'/` — und `pki/0'/0'/` ist die Identität, die die 0o-Wallet über Paymail veröffentlicht. Das Feld im Kartenkopf nimmt diesen Pfad; Enter oder der Pfeil bestätigt ihn, ein leeres Feld schließt die Karte wieder. `pki/` allein ist der Master-Schlüssel — die Wurzel des Namensraums, kein Profil.",
          ],
        },
        {
          heading: 'Das Suffix als Index',
          paragraphs: [
            'Ist das Suffix ein Zähler, trennt nur die Rechnungsnummer eine Zahlung von der nächsten. Seed, Identitätspfad, Gegenpart-Schlüssel und Prefix reichen dann, um jede Adresse eines Bereichs neu zu bauen — genau das tut der Suffix-Scan, ohne etwas zu senden. Ein Suffix, das keine Zahl ist (eine ältere Hülle trägt `alice/status/123/[0]`, dort steckt die Seite noch im Suffix), benennt keinen Slot; der Scan zeigt dafür keine Nonce-Adresse. Ein Suffix in Indexform — `[7]` oder einfach `7` — steht für das Kind an dieser Stelle: die Rechnung trägt dessen Base58-Adresse, nie die Klammern.',
          ],
        },
        {
          heading: 'Ein optionales Segment: der echte Zufallswert',
          paragraphs: [
            'Die Rechnung kann ein weiteres Segment hinter dem Suffix tragen: `prefix/suffix/<random>`. Es ist zu und fügt nichts hinzu, solange es aus ist. Der Zufallswert (16 Byte aus dem CSPRNG) macht eine Adresse eindeutig, auch wenn Prefix und Suffix sich wiederholen — er ist aber nicht aufzählbar: ist der Wert weg, ist die Adresse weg.',
            'Einen vierten String, den nur wir kennen, gibt es bewusst nicht. Der Tweak ist `HMAC(geteiltes Geheimnis, Rechnung)`, und die Rechnung ist der einzige Input, den beide Seiten bauen können — ein Wert, den nur eine Seite kennt, ergäbe zwei verschiedene Adressen. Ihn absichtlich zurückzuhalten ist schlimmer als nutzlos: der Empfänger kann den Ausgabeschlüssel dann nicht ableiten, die Coins sind gesperrt, bis der Halter ihn herausgibt. Das ist Verwahrung, nicht Privatsphäre.',
            'Jede Änderung an einem Baustein — Prefix, Suffix oder Zufallswert — ergibt sofort eine andere Adresse, und nichts warnt davor. Deshalb steht die vollständige Rechnung neben jedem Ergebnis: sie ist der einzige Datensatz, mit dem du oder die Gegenseite die Adresse später wieder bauen können. Bewahre sie mit der Zahlung auf.',
          ],
        },
        {
          heading: 'Was es nicht kann',
          paragraphs: [
            'ECDH bestätigt keine Zahlung. Es leitet eine Adresse ab; ob Coins ankamen, ist eine Frage an die Chain. Dieses Programm spricht nie mit einem Node — es rechnet nur, und darum funktioniert es offline.',
          ],
        },
      ],
    },
    {
      id: 'backup',
      summary: 'Wofür die JSON-Datei gut ist',
      sections: [
        {
          heading: 'Zwei Formate, zwei Zwecke',
          paragraphs: [
            'HD enthält die Wortfolge und den xprv: alles, um wiederherzustellen und auszugeben. Behandle die Datei genau wie das Geld, zu dem sie Zugang gibt.',
            'Watch-only enthält nur den erweiterten öffentlichen Schlüssel und die abgeleiteten Adressen — genug zum Zuschauen, nicht genug zum Ausgeben, und darum unbedenklich auf einer Maschine, die den ganzen Tag online ist.',
          ],
        },
        {
          heading: 'Was nicht drinsteht',
          paragraphs: [
            'Die BIP-39-Passphrase wird nie geschrieben. Ohne sie stellt ein HD-Backup einer passphrasegeschützten Wallet eine leere Wallet wieder her — der Grund, warum das Programm diesen Satz wiederholt.',
          ],
        },
        {
          heading: 'Ein Dokument, kein Tresor',
          paragraphs: [
            'Die Datei ist absichtlich klares JSON: sie soll von anderen Werkzeugen gelesen, gedruckt, verglichen und archiviert werden können. Für die tägliche Aufbewahrung nutzt das 0o-Umfeld das verschlüsselte Kartenformat (AES-256-GCM, ein PBKDF2-Lauf pro Sitzung). Dieser Export ist die Notfallkopie, nicht die tägliche.',
          ],
        },
        {
          heading: 'Ein Backup wieder hereinholen',
          paragraphs: [
            'Eine Datei kommt auf drei Wegen herein: ihren Text einfügen, über den Dateidialog öffnen oder sie ins Fenster ziehen. Das Ziehen ist dieselbe Geste, die auch die 0o-Startseite und 1o Studio annehmen.',
            'Eine HD-Datei stellt Phrase, Pfad und Netzwerk wieder her; eine Nur-beobachten-Datei enthält keine Phrase, wird also angezeigt, aber daraus lässt sich nichts ableiten. Ins Formular übernommen wird mit „Dieses Backup übernehmen" — nach dem Ziehen in ein leeres Formular sofort.',
          ],
        },
      ],
    },
  ],
};

const fr: DocBundle = {
  title: 'Documentation',
  intro:
    'Ce que fait ce programme, étape par étape — de 128 bits aléatoires à une adresse que seule la contrepartie peut recalculer.',
  backLabel: 'Retour au générateur',
  tocLabel: 'Sur cette page',
  steps: [
    {
      id: 'entropy',
      summary: "D'où vient l'aléatoire",
      sections: [
        {
          heading: 'Des bits, pas des mots',
          paragraphs: [
            "Tout commence par des bits bruts : le programme demande au système d'exploitation 128 à 256 bits aléatoires (`crypto.getRandomValues` dans le navigateur, `OsRng` dans la coque de bureau). Le nombre de mots ne décide que de la quantité — 128 bits donnent 12 mots, 160 → 15, 192 → 18, 224 → 21, 256 → 24.",
            "Ces bits sont le secret. Les mots sont une seconde forme, lisible, du même nombre : les écrire n'ajoute rien et ne retire rien.",
          ],
        },
        {
          heading: 'Pourquoi 128 bits suffisent',
          paragraphs: [
            "128 bits décrivent 2^128 possibilités, environ 3,4 × 10^38. Parcourir cet espace reste sans espoir, même avec tous les ordinateurs du monde ; 256 bits n'est pas « plus sûr » d'une manière observable — cela rallonge seulement la phrase. On choisit la longueur selon la façon de conserver la phrase, pas par peur.",
          ],
        },
        {
          heading: 'Quand on ne fait pas confiance à la machine',
          paragraphs: [
            "Un générateur ne vaut que ce que vaut sa source. C'est pourquoi le programme accepte aussi un aléatoire que vous produisez vous-même, et pourquoi il affiche les octets bruts utilisés : la liste de mots peut ainsi être vérifiée face à une seconde implémentation.",
          ],
          bullets: [
            "Système — la source du système d'exploitation, le bon choix pour presque tout le monde.",
            "Dés / pièce — vérifiable : les lancers eux-mêmes sont l'aléatoire.",
            'Hex — réutiliser un aléatoire auquel vous faites déjà confiance.',
            'Pointeur — mélange vos mouvements de souris au pool.',
          ],
        },
      ],
    },
    {
      id: 'mnemonic',
      summary: 'Pourquoi douze mots valent 128 bits',
      sections: [
        {
          heading: "D'abord la somme de contrôle",
          paragraphs: [
            "BIP-39 calcule le SHA-256 de l'entropie et y ajoute ses premiers ENT/32 bits — 4 bits pour 128 bits d'entropie. Cela fait 132 bits, qui se divisent exactement en douze groupes de onze.",
          ],
        },
        {
          heading: 'Onze bits par mot',
          paragraphs: [
            "Chaque groupe de onze bits est un nombre de 0 à 2047 et désigne un mot d'une liste fixe de 2048. La liste est triée et chaque mot est unique dans ses quatre premières lettres : une faute de frappe se voit souvent, et un mot à moitié oublié peut être complété.",
          ],
          bullets: [
            "12 mots = 132 bits = 128 bits d'entropie + 4 bits de contrôle",
            "24 mots = 264 bits = 256 bits d'entropie + 8 bits de contrôle",
            "le dernier mot porte une partie de la somme de contrôle : il n'est pas libre",
          ],
        },
        {
          heading: 'Que signifie « somme valide »',
          paragraphs: [
            'Le programme recalcule la somme après chaque modification. Un mot faux la casse presque toujours — mais une phrase de douze mots sur seize passe par chance. Cette ligne protège donc des fautes de frappe, elle ne prouve rien.',
          ],
        },
        {
          heading: 'La phrase de passe facultative',
          paragraphs: [
            "BIP-39 permet une seconde phrase de passe, librement choisie. Elle n'est stockée nulle part et ne fait pas partie des mots : les mêmes douze mots avec une autre phrase de passe forment un portefeuille entièrement différent. Deux conséquences : l'écrire à côté des mots annule son intérêt, et la perdre revient à perdre le portefeuille.",
          ],
        },
      ],
    },
    {
      id: 'derivation',
      summary: "À quoi sert un chemin, et ce qu'il fait",
      sections: [
        {
          heading: 'Une graine, beaucoup de clés',
          paragraphs: [
            "BIP-32 transforme la phrase en graine maîtresse (PBKDF2-HMAC-SHA512, 2048 tours), puis en arbre : chaque nœud peut produire 2^31 enfants normaux et 2^31 durcis. Un chemin est l'adresse d'un nœud — `m/0'/3'/7` est le huitième enfant du quatrième enfant du premier enfant durci.",
          ],
        },
        {
          heading: 'Durci ou non',
          paragraphs: [
            "Un enfant durci (`'` ou `h`) se calcule à partir de la clé privée : une xpub ne pourra jamais le reproduire. Un enfant normal se calcule à partir de la clé publique seule — c'est ce qui permet à une machine watch-only de voir les paiements entrants sans pouvoir dépenser. Règle simple : durci pour les niveaux de compte, normal pour les adresses en dessous.",
          ],
        },
        {
          heading: 'Un chemin est une structure, pas une sécurité',
          paragraphs: [
            "Aucun chemin n'est plus fort qu'un autre ; l'arbre n'est pas un labyrinthe. Les chemins existent pour que deux portefeuilles trouvent la même clé, et pour réserver une clé par usage : une branche pour recevoir, une pour la monnaie, une pour une fonction. Les standards le fixent : `m/44'/0'/0'/0/i` (BIP-44), `m/1'/1'/` pour l'identité ECDH chez 0o.",
          ],
        },
        {
          heading: 'Crochets et origine de clé',
          paragraphs: [
            "Le portefeuille 0o écrit les deux branches d'un coup : `m/0/[0:0;1:0]` désigne l'enfant externe et l'enfant interne du même compte. En mode crochets, ce programme dérive exactement ces clés et indique de laquelle vient une adresse.",
            "Le `[73c5da0a/0/0]` à côté d'une adresse est une origine de clé : quatre octets du hachage de la clé maîtresse plus le chemin. Elle nomme la graine, pas la personne — deux cartes issues de la même phrase la partagent, et c'est ainsi qu'un portefeuille reconnaît sa propre sauvegarde.",
          ],
        },
        {
          heading: "Le dernier pas : l'adresse",
          paragraphs: [
            "Une clé publique devient une adresse en la hachant (HASH160) puis en l'enveloppant en Base58Check avec un octet de version — `1…` sur le mainnet, `m…`/`n…` sur le testnet. L'adresse n'est pas la clé : c'est la serrure, et la clé l'ouvre.",
          ],
        },
      ],
    },
    {
      id: 'ecdh',
      summary: "Pourquoi les paiements utilisent ECDH au lieu d'une adresse",
      sections: [
        {
          heading: "Le problème de l'adresse fixe",
          paragraphs: [
            'Une adresse de paiement statique est une étiquette publique : quiconque vous a payé une fois voit tous les paiements suivants. Un commerce ne peut pas donner la même adresse à chaque client et prétendre que les factures sont sans lien.',
          ],
        },
        {
          heading: 'Un secret que seuls les deux côtés connaissent',
          paragraphs: [
            "L'échange de clés Diffie-Hellman sur courbe elliptique donne le même point aux deux parties sans jamais l'envoyer : notre clé privée fois leur clé publique égale leur clé privée fois notre clé publique. De ce point, les deux dérivent le même ajustement, l'ajoutent à leur clé d'identité et arrivent à la même clé de paiement — seul le destinataire détient une clé privée capable de dépenser.",
          ],
        },
        {
          heading: 'BRC-42 : la facture est la matière de dérivation',
          paragraphs: [
            "BRC-42 formalise cela : HMAC-SHA256(secret partagé, numéro de facture) devient l'ajustement, et la clé de paiement est clé d'identité + ajustement. Changez le numéro de facture et l'adresse change ; la contrepartie peut toujours la recalculer, un tiers non.",
          ],
        },
        {
          heading: 'BRC-29 : une forme pour la facture',
          paragraphs: [
            "BRC-29 fixe l'allure de ce numéro : `2-<niveau de sécurité>-<protocole>-<préfixe> <suffixe>`. Le niveau est une règle de permission du portefeuille, pas une force — 0 = aucune permission, 1 = une fois par protocole, 2 = consentement par contrepartie (le choix habituel des paiements). L'identifiant de protocole nomme l'application (`3241645161d8` = paymail). Les deux entrent dans la chaîne hachée : l'autre côté doit utiliser les mêmes, sinon les adresses divergent sans bruit.",
          ],
        },
        {
          heading: 'Notre convention — pourquoi les deux sont affichées',
          paragraphs: [
            "Le portefeuille 0o et son service paymail hachent `prefix/suffix` sans enveloppe. Mêmes clés, même calcul, chaîne différente — donc adresse différente. Ce programme montre les deux formats côte à côte pour qu'une récupération ne finisse pas en « bonnes clés, mauvaise adresse ».",
          ],
        },
        {
          heading: "L'identité vient d'un chemin de profil",
          paragraphs: [
            "L'identité avec laquelle la carte calcule n'est pas la clé de la carte 2 : elle vit sur un chemin de profil BRC-157 `pki/<branche>'/<profil>'/` — et `pki/0'/0'/` est l'identité que le portefeuille 0o publie via paymail. Le champ en tête de carte prend ce chemin ; Entrée ou la flèche le valide, un champ vide referme la carte. `pki/` seul est la clé maîtresse — la racine de l'espace de noms, pas un profil.",
          ],
        },
        {
          heading: 'Le suffixe comme index',
          paragraphs: [
            "Si le suffixe est un compteur, seul le numéro de facture sépare un paiement du suivant. Graine, chemin d'identité, clé de la contrepartie et préfixe suffisent alors à reconstruire toutes les adresses d'une plage — c'est ce que fait le balayage de suffixes, sans rien diffuser. Un suffixe qui n'est pas un nombre (`7/[0]`, un identifiant de publication) ne nomme aucun emplacement : le balayage n'affiche alors aucune adresse de nonce. Un suffixe sous forme d'indice — `[7]` ou simplement `7` — désigne l'enfant à cette position : la facture porte son adresse Base58, jamais les crochets.",
          ],
        },
        {
          heading: 'Un seul segment optionnel : la vraie valeur aléatoire',
          paragraphs: [
            "La facture peut porter un segment de plus après le suffixe : `prefix/suffix/<random>`. Il est éteint et n'ajoute rien à la chaîne tant qu'il le reste. L'aléatoire (16 octets du CSPRNG) rend une adresse unique même si le préfixe et le suffixe se répètent, mais il n'est pas énumérable : perdez la valeur et l'adresse est perdue.",
            "Il n'y a volontairement pas de quatrième texte connu de nous seuls. Le tweak est `HMAC(secret partagé, facture)`, et la facture est la seule entrée que les deux côtés peuvent construire — une valeur connue d'un seul côté donnerait deux adresses différentes. La retenir volontairement est pire qu'inutile : le destinataire ne peut alors plus dériver la clé de dépense, les pièces restent bloquées jusqu'à ce que le détenteur la libère. C'est de la détention, pas de la confidentialité.",
            "Chaque modification d'une brique — préfixe, suffixe ou valeur aléatoire — donne immédiatement une autre adresse, sans aucun avertissement. C'est pourquoi la facture complète figure à côté de chaque résultat : c'est le seul relevé qui permet à vous ou à l'autre côté de reconstruire l'adresse plus tard. Conservez-la avec le paiement.",
          ],
        },
        {
          heading: "Ce qu'il ne peut pas faire",
          paragraphs: [
            "ECDH ne confirme pas un paiement. Il dérive une adresse ; savoir si les pièces sont arrivées est une question pour la chaîne. Ce programme ne parle jamais à un nœud — il calcule seulement, et c'est pour cela qu'il fonctionne hors ligne.",
          ],
        },
      ],
    },
    {
      id: 'backup',
      summary: 'À quoi sert le fichier JSON',
      sections: [
        {
          heading: 'Deux formats, deux usages',
          paragraphs: [
            "HD contient la phrase et la xprv : tout ce qu'il faut pour restaurer et dépenser. Traitez ce fichier exactement comme l'argent auquel il donne accès.",
            'Watch-only ne contient que la clé publique étendue et les adresses dérivées — de quoi surveiller, pas de quoi dépenser, donc sans risque sur une machine toujours en ligne.',
          ],
        },
        {
          heading: "Ce qui n'y est pas",
          paragraphs: [
            "La phrase de passe BIP-39 n'est jamais écrite. Sans elle, une sauvegarde HD d'un portefeuille protégé restaure un portefeuille vide — d'où la répétition de cette phrase dans le programme.",
          ],
        },
        {
          heading: 'Un document, pas un coffre',
          paragraphs: [
            "Le fichier est du JSON simple à dessein : il doit être lu, imprimé, comparé et archivé par d'autres outils. Pour la conservation quotidienne, l'écosystème 0o utilise le format de carte chiffré (AES-256-GCM, un calcul PBKDF2 par session). Cet export est la copie d'urgence, pas la copie quotidienne.",
          ],
        },
        {
          heading: 'Récupérer une sauvegarde',
          paragraphs: [
            "Un fichier revient de trois façons : collez son texte, ouvrez-le par le sélecteur, ou déposez-le dans la fenêtre. Le dépôt est le même geste que sur la page d'accueil de 0o et dans 1o Studio.",
            "Un fichier HD restaure la phrase, le chemin et le réseau ; un fichier en lecture seule ne contient aucune phrase : il est affiché, mais rien ne peut en être dérivé. Le formulaire se remplit avec « Utiliser cette sauvegarde » — après un dépôt dans un formulaire vide, il l'est aussitôt.",
          ],
        },
      ],
    },
  ],
};

const es: DocBundle = {
  title: 'Documentación',
  intro:
    'Qué hace este programa, paso a paso — de 128 bits aleatorios a una dirección que solo la contraparte puede recalcular.',
  backLabel: 'Volver al generador',
  tocLabel: 'En esta página',
  steps: [
    {
      id: 'entropy',
      summary: 'De dónde viene el azar',
      sections: [
        {
          heading: 'Bits, no palabras',
          paragraphs: [
            'Todo empieza como bits crudos: el programa pide al sistema operativo de 128 a 256 bits aleatorios (`crypto.getRandomValues` en el navegador, `OsRng` en la carcasa de escritorio). El número de palabras solo decide cuántos — 128 bits dan 12 palabras, 160 → 15, 192 → 18, 224 → 21, 256 → 24.',
            'Esos bits son el secreto. Las palabras son una segunda forma, legible, del mismo número: escribirlas no añade nada y no quita nada.',
          ],
        },
        {
          heading: 'Por qué 128 bits bastan',
          paragraphs: [
            '128 bits describen 2^128 posibilidades, unos 3,4 × 10^38. Recorrer ese espacio sigue siendo inútil incluso con todos los ordenadores del mundo; 256 bits no es «más seguro» de una forma observable — solo alarga la frase. La longitud se elige según cómo quieras guardar la frase, no por miedo.',
          ],
        },
        {
          heading: 'Cuando no confías en la máquina',
          paragraphs: [
            'Un generador vale lo que vale su fuente. Por eso el programa también acepta azar que produces tú, y por eso muestra los bytes crudos que usó: así la lista de palabras se puede comparar con una segunda implementación.',
          ],
          bullets: [
            'Sistema — la fuente del sistema operativo, lo correcto para casi todos.',
            'Dados / moneda — auditable: los lanzamientos son el azar.',
            'Hex — reutilizar azar en el que ya confías.',
            'Puntero — mezcla el movimiento del ratón en la reserva.',
          ],
        },
      ],
    },
    {
      id: 'mnemonic',
      summary: 'Por qué doce palabras son 128 bits',
      sections: [
        {
          heading: 'Primero la suma de control',
          paragraphs: [
            'BIP-39 toma el SHA-256 de la entropía y añade sus primeros ENT/32 bits — 4 bits para 128 bits de entropía. Eso da 132 bits, que se dividen exactamente en doce grupos de once.',
          ],
        },
        {
          heading: 'Once bits por palabra',
          paragraphs: [
            'Cada grupo de once bits es un número de 0 a 2047 y apunta a una palabra de una lista fija de 2048. La lista está ordenada y cada palabra es única en sus cuatro primeras letras, así que un error de escritura se suele ver y una palabra a medias se puede completar.',
          ],
          bullets: [
            '12 palabras = 132 bits = 128 bits de entropía + 4 bits de control',
            '24 palabras = 264 bits = 256 bits de entropía + 8 bits de control',
            'la última palabra lleva parte de la suma de control, no es libre',
          ],
        },
        {
          heading: 'Qué significa «suma válida»',
          paragraphs: [
            'El programa recalcula la suma tras cada cambio. Una palabra equivocada casi siempre la rompe — pero una de cada dieciséis frases de doce palabras la pasa por suerte. La línea protege de erratas, no demuestra nada.',
          ],
        },
        {
          heading: 'La frase de contraseña opcional',
          paragraphs: [
            'BIP-39 permite una segunda frase de contraseña, elegida libremente. No se guarda en ningún sitio y no forma parte de las palabras: las mismas doce palabras con otra frase de contraseña son una cartera completamente distinta. Dos consecuencias: escribirla junto a las palabras anula su propósito, y perderla es perder la cartera.',
          ],
        },
      ],
    },
    {
      id: 'derivation',
      summary: 'Para qué sirve una ruta y qué hace',
      sections: [
        {
          heading: 'Una semilla, muchas claves',
          paragraphs: [
            "BIP-32 convierte la frase en una semilla maestra (PBKDF2-HMAC-SHA512, 2048 rondas) y de ahí en un árbol: cada nodo puede producir 2^31 hijos normales y 2^31 endurecidos. Una ruta es la dirección de un nodo — `m/0'/3'/7` es el octavo hijo del cuarto hijo del primer hijo endurecido.",
          ],
        },
        {
          heading: 'Endurecido o no',
          paragraphs: [
            "Un hijo endurecido (`'` o `h`) se calcula desde la clave privada, así que una xpub nunca podrá reproducirlo. Un hijo normal se calcula solo con la clave pública — eso permite que una máquina watch-only vea pagos entrantes sin poder gastar. Regla práctica: endurecido para los niveles de cuenta, normal para las direcciones por debajo.",
          ],
        },
        {
          heading: 'Una ruta es estructura, no seguridad',
          paragraphs: [
            "Ninguna ruta es más fuerte que otra; el árbol no es un laberinto. Las rutas existen para que dos carteras encuentren la misma clave y para reservar una clave por propósito: una rama para recibir, otra para el cambio, otra para una función. Los estándares lo fijan: `m/44'/0'/0'/0/i` (BIP-44), `m/1'/1'/` para la identidad ECDH en 0o.",
          ],
        },
        {
          heading: 'Corchetes y origen de clave',
          paragraphs: [
            'La cartera 0o escribe ambas ramas a la vez: `m/0/[0:0;1:0]` significa el hijo externo y el interno de la misma cuenta. En modo corchetes este programa deriva exactamente esas claves y muestra de cuál viene una dirección.',
            'El `[73c5da0a/0/0]` junto a una dirección es un origen de clave: cuatro bytes del hash de la clave maestra más la ruta. Nombra la semilla, no a la persona — dos tarjetas de la misma frase lo comparten, y así una cartera reconoce su propia copia de seguridad.',
          ],
        },
        {
          heading: 'El último paso: la dirección',
          paragraphs: [
            'Una clave pública se convierte en dirección al hashearla (HASH160) y envolver el resultado en Base58Check con un byte de versión — `1…` en mainnet, `m…`/`n…` en testnet. La dirección no es la clave: es la cerradura, y la clave es lo que la abre.',
          ],
        },
      ],
    },
    {
      id: 'ecdh',
      summary: 'Por qué los pagos usan ECDH en vez de una sola dirección',
      sections: [
        {
          heading: 'El problema de la dirección fija',
          paragraphs: [
            'Una dirección de pago estática es una etiqueta pública: quien te pagó una vez ve todos los pagos posteriores. Un negocio no puede dar la misma dirección a cada cliente y afirmar que las facturas no tienen relación.',
          ],
        },
        {
          heading: 'Un secreto que solo conocen los dos lados',
          paragraphs: [
            'El intercambio Diffie-Hellman de curva elíptica da a ambas partes el mismo punto sin enviarlo nunca: nuestra clave privada por su clave pública es igual a su clave privada por nuestra clave pública. Desde ese punto los dos derivan el mismo ajuste, lo suman a su clave de identidad y llegan a la misma clave de pago — mientras solo el receptor tiene una clave privada que puede gastar.',
          ],
        },
        {
          heading: 'BRC-42: la factura es el material de derivación',
          paragraphs: [
            'BRC-42 lo formaliza: HMAC-SHA256(secreto compartido, número de factura) es el ajuste, y la clave de pago es clave de identidad + ajuste. Cambia el número de factura y cambia la dirección; la contraparte siempre puede recalcularla, un tercero no.',
          ],
        },
        {
          heading: 'BRC-29: una forma para la factura',
          paragraphs: [
            'BRC-29 fija cómo se ve ese número: `2-<nivel de seguridad>-<protocolo>-<prefijo> <sufijo>`. El nivel es una regla de permisos de la cartera, no una fuerza — 0 = sin permisos, 1 = una vez por protocolo, 2 = consentimiento por contraparte (lo habitual en pagos). El id de protocolo nombra la aplicación (`3241645161d8` es paymail). Ambos van dentro de la cadena hasheada: el otro lado debe usar los mismos o las direcciones divergen en silencio.',
          ],
        },
        {
          heading: 'Nuestra convención — por qué se muestran ambas',
          paragraphs: [
            'La cartera 0o y su servicio paymail hashean `prefix/suffix` sin envoltorio. Mismas claves, misma aritmética, cadena distinta — y por tanto dirección distinta. Este programa muestra ambos formatos juntos para que una recuperación no acabe en «claves correctas, dirección equivocada».',
          ],
        },
        {
          heading: 'La identidad viene de una ruta de perfil',
          paragraphs: [
            "La identidad con la que calcula la tarjeta no es la clave de la tarjeta 2: vive en una ruta de perfil BRC-157 `pki/<rama>'/<perfil>'/` — y `pki/0'/0'/` es la identidad que la cartera 0o publica vía paymail. El campo de la cabecera toma esa ruta; Enter o la flecha la confirman, y un campo vacío vuelve a cerrar la tarjeta. `pki/` solo es la clave maestra — la raíz del espacio de nombres, no un perfil.",
          ],
        },
        {
          heading: 'El sufijo como índice',
          paragraphs: [
            'Si el sufijo es un contador, solo el número de factura separa un pago del siguiente. Semilla, ruta de identidad, clave de la contraparte y prefijo bastan entonces para reconstruir todas las direcciones de un rango — eso hace el escaneo de sufijos, sin difundir nada. Un sufijo que no es un número (un sobre antiguo lleva `alice/status/123/[0]`, donde la página sigue en el sufijo) no nombra ningún hueco: el escaneo no muestra dirección de nonce para él. Un sufijo en forma de índice — `[7]` o simplemente `7` — designa el hijo en esa posición: la factura lleva su dirección Base58, nunca los corchetes.',
          ],
        },
        {
          heading: 'Un solo segmento opcional: el valor aleatorio real',
          paragraphs: [
            'La factura puede llevar un segmento más detrás del sufijo: `prefix/suffix/<random>`. Está apagado y no añade nada a la cadena mientras lo esté. El aleatorio (16 bytes del CSPRNG) hace única una dirección aunque el prefijo y el sufijo se repitan, pero no es enumerable: si se pierde el valor, se pierde la dirección.',
            'No hay a propósito un cuarto texto conocido solo por nosotros. El tweak es `HMAC(secreto compartido, factura)`, y la factura es la única entrada que ambas partes pueden construir — un valor conocido por una sola parte daría dos direcciones distintas. Retenerlo a propósito es peor que inútil: el destinatario ya no puede derivar la clave de gasto, las monedas quedan bloqueadas hasta que el titular lo libere. Eso es custodia, no privacidad.',
            'Cualquier cambio en una pieza — prefijo, sufijo o valor aleatorio — da inmediatamente otra dirección, y nada avisa. Por eso la factura completa aparece junto a cada resultado: es el único registro que permite a usted o a la otra parte reconstruir la dirección después. Guárdela con el pago.',
          ],
        },
        {
          heading: 'Lo que no puede hacer',
          paragraphs: [
            'ECDH no confirma un pago. Deriva una dirección; si llegaron las monedas es una pregunta para la cadena. Este programa nunca habla con un nodo — solo calcula, y por eso funciona sin conexión.',
          ],
        },
      ],
    },
    {
      id: 'backup',
      summary: 'Para qué sirve el archivo JSON',
      sections: [
        {
          heading: 'Dos formatos, dos propósitos',
          paragraphs: [
            'HD contiene la frase y la xprv: todo lo necesario para restaurar y gastar. Trata el archivo exactamente como el dinero al que da acceso.',
            'Watch-only contiene solo la clave pública extendida y las direcciones derivadas — suficiente para vigilar, no para gastar, y por eso seguro en una máquina siempre conectada.',
          ],
        },
        {
          heading: 'Lo que no está',
          paragraphs: [
            'La frase de contraseña BIP-39 nunca se escribe. Sin ella, una copia HD de una cartera protegida restaura una cartera vacía — la razón por la que el programa repite esa frase.',
          ],
        },
        {
          heading: 'Un documento, no una caja fuerte',
          paragraphs: [
            'El archivo es JSON plano a propósito: debe poder leerse, imprimirse, compararse y archivarse por otras herramientas. Para el almacenamiento diario el ecosistema 0o usa el formato de tarjeta cifrado (AES-256-GCM, un cálculo PBKDF2 por sesión). Esta exportación es la copia de emergencia, no la diaria.',
          ],
        },
        {
          heading: 'Recuperar una copia',
          paragraphs: [
            'Un archivo entra de tres maneras: pega su texto, ábrelo con el selector o arrástralo a la ventana. Arrastrar es el mismo gesto que aceptan la página de inicio de 0o y 1o Studio.',
            'Un archivo HD restaura la frase, la ruta y la red; un archivo de solo lectura no lleva frase, así que se muestra pero no se puede derivar nada de él. El formulario se rellena al pulsar «Usar esta copia» — tras arrastrar a un formulario vacío, se rellena al instante.',
          ],
        },
      ],
    },
  ],
};

/** English variant — the same wording, its own key keeps the registry complete. */
const american: DocBundle = { ...en };

export const DOCUMENTATION: Record<DocLocaleId, DocBundle> = { en, de, fr, es, american_revolutioneers: american };

/** Never throws: an unknown language id reads English, the fallback of the whole app. */
export function docsFor(locale: string): DocBundle {
  return DOCUMENTATION[locale as DocLocaleId] ?? DOCUMENTATION.en;
}

/** One step by id — `undefined` only if a bundle is incomplete, which the tests forbid. */
export function docStep(bundle: DocBundle, id: DocStepId): DocStep | undefined {
  return bundle.steps.find(step => step.id === id);
}
