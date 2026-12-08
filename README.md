# SignalScope Capture

Strumenti locali per acquisizioni video nel formato SCAP. Nessun servizio remoto, upload o telemetria automatica.

## Requisiti

Python 3.12 x64 su Windows 10/11. Video MP4 H.264, 640×360 o 854×480, 20–30 fps, durata 20–30 secondi, senza tracce audio.

```powershell
python -m venv .venv
.venv/Scripts/python -m pip install -r requirements-dev.txt
.venv/Scripts/python -m pytest -q
```

## Strumenti da terminale

```powershell
.venv/Scripts/python pack.py input.mp4 metadata.json capture.scap
.venv/Scripts/python read.py capture.scap
```

I percorsi sono input forniti dall'utente. Nessun video è incluso nel repository. Il packer verifica il profilo video e non sovrascrive un output esistente. Il lettore verifica formato, dimensioni e integrità del payload.

Il JSON richiede `capture_id` (lettere, cifre, trattini o underscore), `display_name`, `recorded_at`, `source_type`, `location_hint`, `codec` (`h264_mp4`), `width`, `height`, `fps` e `duration_ms`. Gli altri campi testuali hanno un limite di 256 caratteri. Il packer aggiunge automaticamente le informazioni di offuscamento. Le date sono dichiarazioni della sorgente, non certificazioni.

## Formato

SCAP 1.0 usa un header di 52 byte, JSON UTF-8 limitato a 64 KiB e un payload massimo di 500 MiB. La lettura è incrementale. L'hash SHA-256 verifica il contenuto decodificato; l'offuscamento reversibile non è cifratura sicura né protezione dei contenuti. I normali lettori video non interpretano direttamente il contenitore.
