#!/usr/bin/env python3
"""SENTINELA EXTERNA do Cérebro: roda FORA da VPS (GitHub Actions a cada 5 min; depois também na VM da Oracle) e
avisa no Telegram (bot Odin) só quando um alvo MUDA de estado (caiu / voltou). Se a VPS morrer, é ela que avisa.

Alvos: Cérebro /healthz, n8n /healthz, Chatwoot (atendimento), site do Solimões, batimento da VPS no Cérebro (vigia
do host vivo) e validade dos certificados TLS (aviso com 14 dias). Cada falha é confirmada 2 vezes (10 s) antes de
contar. Resultado de cada rodada vai para o Cérebro (POST /api/v1/saude/checagens, tela Saúde); com o Cérebro fora,
as checagens ficam guardadas no estado e são enviadas quando ele voltar (o tempo fora entra no SLO).

Segredos só por ambiente (nunca impressos): TELEGRAM_TOKEN, TELEGRAM_CHAT, CEREBRO_TOKEN (escopos agente+ler).
Estado: SENTINELA_ESTADO (padrão ./estado/estado.json; no Actions vai e volta pelo cache).
Teste sem rede de verdade: SENTINELA_ALVOS=<json> e SENTINELA_SECO=1 (não manda Telegram nem POST; imprime).
Só stdlib.
"""
import datetime as dt
import json
import os
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request

CEREBRO = os.environ.get("SENTINELA_CEREBRO", "https://cerebro.paulocodex.com").rstrip("/")
ALVOS_PADRAO = [
    {"alvo": "cerebro", "url": CEREBRO + "/healthz", "esperado": [200]},
    {"alvo": "n8n", "url": "https://n8n.srv2096709.hstgr.cloud/healthz", "esperado": [200]},
    {"alvo": "atendimento", "url": "https://atendimento.paulocodex.com/", "esperado": [200, 301, 302]},
    {"alvo": "solimoes", "url": "https://esporteclubesolimoes.com.br/", "esperado": [200]},
]
TLS_HOSTS = ["cerebro.paulocodex.com", "n8n.srv2096709.hstgr.cloud", "atendimento.paulocodex.com",
             "esporteclubesolimoes.com.br"]
TLS_DIAS = 14
BATIMENTO_MAX_S = 600
ESTADO = os.environ.get("SENTINELA_ESTADO", os.path.join(os.path.dirname(os.path.abspath(__file__)), "estado", "estado.json"))
SECO = os.environ.get("SENTINELA_SECO") == "1"
UA = "cerebro-sentinela/1 (+github actions)"


def agora():
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def http(url, token=None, timeout=15):
    h = {"User-Agent": UA}
    if token:
        h["Authorization"] = "Bearer " + token
    t = time.time()
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=timeout) as r:
            return r.status, r.read(200000), int((time.time() - t) * 1000)
    except urllib.error.HTTPError as e:
        return e.code, b"", int((time.time() - t) * 1000)
    except Exception as e:  # noqa: BLE001 - rede, DNS, TLS
        return type(e).__name__, b"", int((time.time() - t) * 1000)


def checar_url(a):
    """2 tentativas com 10 s entre elas: só conta como fora se as duas falharem."""
    cod, ms = None, 0
    for tent in range(2):
        cod, _, ms = http(a["url"])
        if cod in a["esperado"]:
            return True, ms, str(cod)
        if tent == 0:
            time.sleep(10)
    return False, ms, str(cod)


def checar_tls(host):
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=10) as s, ctx.wrap_socket(s, server_hostname=host) as t:
            fim = dt.datetime.strptime(str((t.getpeercert() or {})["notAfter"]), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
        dias = (fim - agora()).days
        return dias >= TLS_DIAS, dias
    except Exception as e:  # noqa: BLE001
        return False, f"erro {type(e).__name__}"


def checar_batimento(token):
    """Batimento da VPS no Cérebro: prova que o host (vigia de 1 min) está vivo. Cérebro fora = desconhecido."""
    if not token:
        return None, None, "sem token"
    cod, corpo, ms = http(CEREBRO + "/api/v1/ao-vivo", token)
    if cod != 200:
        return None, ms, f"Cérebro respondeu {cod}"
    try:
        maqs = {m["maquina"]: m for m in json.loads(corpo).get("maquinas", [])}
    except ValueError:
        return None, ms, "resposta inválida"
    vps = maqs.get("vps")
    if not vps:
        return False, ms, "máquina vps nunca bateu"
    seg = int(vps.get("segundos_sem_batimento") or 0)
    return seg <= BATIMENTO_MAX_S, ms, f"{seg}s sem batimento"


def telegram(texto):
    if SECO:
        print("TELEGRAM (seco):", texto)
        return True
    tok, chat = os.environ.get("TELEGRAM_TOKEN", ""), os.environ.get("TELEGRAM_CHAT", "")
    if not tok or not chat:
        print("aviso: sem TELEGRAM_TOKEN/TELEGRAM_CHAT; alerta não enviado")
        return False
    dados = json.dumps({"chat_id": chat, "text": texto, "disable_web_page_preview": True}).encode()
    req = urllib.request.Request(f"https://api.telegram.org/bot{tok}/sendMessage", data=dados,
                                 headers={"Content-Type": "application/json", "User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status == 200
    except Exception as e:  # noqa: BLE001 - nunca imprime a URL (tem o token)
        print("aviso: Telegram falhou:", type(e).__name__)
        return False


def enviar_cerebro(token, checagens):
    if SECO or not token or not checagens:
        return bool(SECO)
    req = urllib.request.Request(CEREBRO + "/api/v1/saude/checagens", method="POST",
                                 data=json.dumps({"origem": os.environ.get("SENTINELA_ORIGEM", "github-actions"),
                                                  "checagens": checagens[-500:]}).encode(),
                                 headers={"Authorization": "Bearer " + token, "Content-Type": "application/json",
                                          "User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status == 200
    except Exception as e:  # noqa: BLE001
        print("aviso: Cérebro não recebeu as checagens agora:", type(e).__name__)
        return False


def main():
    alvos = json.loads(os.environ["SENTINELA_ALVOS"]) if os.environ.get("SENTINELA_ALVOS") else ALVOS_PADRAO
    token = os.environ.get("CEREBRO_TOKEN", "")
    try:
        est = json.load(open(ESTADO, encoding="utf-8"))
    except (OSError, ValueError):
        est = {}
    estados, pendentes = est.get("estados", {}), est.get("pendentes", [])
    quando = agora().isoformat()
    res = []
    for a in alvos:
        ok, ms, det = checar_url(a)
        res.append({"alvo": a["alvo"], "ok": ok, "ms": ms, "detalhe": det})
    if not os.environ.get("SENTINELA_ALVOS"):
        ruins = []
        for h in TLS_HOSTS:
            ok, dias = checar_tls(h)
            if not ok:
                ruins.append(f"{h} ({dias} dias)" if isinstance(dias, int) else f"{h} ({dias})")
        res.append({"alvo": "tls", "ok": not ruins, "ms": None,
                    "detalhe": ("vence logo: " + ", ".join(ruins)) if ruins else f"todos com >= {TLS_DIAS} dias"})
        ok, ms, det = checar_batimento(token)
        if ok is not None:
            res.append({"alvo": "vps-batimento", "ok": ok, "ms": ms, "detalhe": det})
    avisos = []
    for r in res:
        antes = estados.get(r["alvo"], {})
        novo = "ok" if r["ok"] else "fora"
        if antes.get("estado") != novo:
            if antes or novo == "fora":  # primeira rodada: só avisa o que já nasce fora
                if novo == "fora":
                    avisos.append(f"FORA: {r['alvo']} ({r['detalhe']})")
                else:
                    desde = antes.get("desde")
                    mins = int((agora() - dt.datetime.fromisoformat(desde)).total_seconds() // 60) if desde else 0
                    avisos.append(f"VOLTOU: {r['alvo']} (fora por {mins} min)")
            estados[r["alvo"]] = {"estado": novo, "desde": quando}
        r["quando"] = quando
    if os.environ.get("SENTINELA_TESTE") == "1":  # disparo manual com teste=true: prova o caminho do aviso
        print("teste do aviso no Telegram:", "entregue" if telegram("Sentinela externa (GitHub): teste do aviso, pode ignorar.") else "FALHOU")
    if avisos:
        telegram("Sentinela externa (GitHub): " + "; ".join(avisos))
    pendentes = (pendentes + res)[-2000:]
    if enviar_cerebro(token, pendentes):
        pendentes = []
    os.makedirs(os.path.dirname(ESTADO), exist_ok=True)
    with open(ESTADO, "w", encoding="utf-8") as f:
        json.dump({"estados": estados, "pendentes": pendentes, "ultima": quando}, f, ensure_ascii=False)
    for r in res:
        print(f"{r['alvo']}: {'ok' if r['ok'] else 'FORA'} ({r['detalhe']})")
    print(f"pendentes para o Cérebro: {len(pendentes)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
