# PassAudit

PassAudit is a modular CLI password security analyzer focused on entropy-driven strength analysis, crack-time estimation, and attack-surface simulation.

## Features

- Character set detection (lowercase, uppercase, numbers, symbols)
- Entropy calculation (`length * log2(pool_size)`)
- Strength classification (`Weak`, `Medium`, `Strong`, `Very Strong`)
- Overflow-safe crack-time estimation using log-space math
- Attack simulation:
  - dictionary detection (with basic leetspeak normalization)
  - keyboard pattern detection (`qwerty`, `asdf`, reverse sequences)
  - sequential run detection (`1234`, `abcd`, reverse)
  - repeated character detection
  - weighted risk scoring model

## Run (module mode)

```bash
python3 -m cli.main "P@ssw0rd123!"
```

## Run (JSON output)

```bash
python3 -m cli.main "P@ssw0rd123!" --output json
```

## Enable debug logs

```bash
python3 -m cli.main "P@ssw0rd123!" --debug
```

## Install as package

```bash
pip install -e .
passaudit "P@ssw0rd123!"
```

## Tests

```bash
pytest
```
