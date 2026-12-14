# Caixa de ferramentas dos cenários de ataque. Uso exclusivo do laboratório isolado:
# o único alvo é a aplicação-isca, atrás do nginx, na rede lab 10.77.0.0/24.
FROM kalilinux/kali-rolling

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        hydra sqlmap ffuf nikto curl python3 ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /attack
COPY wordlists/ wordlists/
COPY scenarios/ scenarios/
COPY run.py .

# Não roda nada sozinho: os cenários são disparados por `make attack-all` ou
# `make attack-<cenário>`, sempre contra o alvo do laboratório.
ENTRYPOINT ["python3", "run.py"]
