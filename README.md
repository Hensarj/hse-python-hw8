# Домашнее задание 8 — Scapy и анализ HTTP
**Абаляев Олег, МКБ261**

[Открыть notebook в Colab](https://colab.research.google.com/github/Hensarj/hse-python-hw8/blob/main/%D0%90%D0%B1%D0%B0%D0%BB%D1%8F%D0%B5%D0%B2_%D0%9E%D0%BB%D0%B5%D0%B3_%D0%94%D0%978.ipynb).

## Состав
- `Абаляев_Олег_ДЗ8.ipynb` — подготовка Scapy, анализ HTTP, учебный XSS, сравнение результатов.
- `Абаляев_Олег_ДЗ8.py` — скрипт захвата и анализа.
- `requirements.txt` — зависимость Scapy.
- `README.md` — порядок запуска и статус работы.

## Запуск
Python 3.10+; проверка кода проводилась на Python 3.14.9 / Scapy 2.8.0.

```bash
python -m pip install -r requirements.txt
python Абаляев_Олег_ДЗ8.py --help
```

Только для собственного официального Gruyere на `127.0.0.1:8008` и в среде с разрешённым захватом:

```bash
python Абаляев_Олег_ДЗ8.py capture --seconds 180 --output Абаляев_Олег_ДЗ8.pcap
```

Во время захвата выполнить обычные действия

```bash
python Абаляев_Олег_ДЗ8.py analyze Абаляев_Олег_ДЗ8.pcap --output analysis.json
```
