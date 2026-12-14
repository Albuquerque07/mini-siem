workspace "mini-siem" "SIEM for web traffic: nginx logs to alerts and incidents" {

    model {
        analyst = person "Analyst" "Triages alerts and incidents in the dashboard."
        attacker = person "Attacker" "Probes and attacks the exposed web application." {
            tags "External"
        }

        lab = softwareSystem "Lab" "Isolated target: exposed web app, legitimate traffic and attack scenarios." {
            nginx = container "nginx" "Reverse proxy; writes one JSON access-log line per request." "nginx"
            bait = container "Bait app" "Minimal store (login, pages, search) that generates observable traffic." "Python / stdlib"
            simulator = container "Traffic simulator" "Three profiles of deterministic legitimate traffic." "Python"
            attackkit = container "Attack kit" "Six scenarios (Hydra, sqlmap, ffuf, Nikto, spike, recon-then-attack)." "Kali tools"
        }

        siem = softwareSystem "mini-siem" "Collects nginx logs, detects attacks, supports triage." {
            collector = container "Collector" "Tails the JSON log; stores events with a transactional checkpoint." "Python" {
                tags "Core"
            }
            engine = container "Rule engine" "Sliding-window and pattern rules; dedup and correlation." "Python" {
                tags "Core"
            }
            api = container "API" "Auth and triage endpoints." "FastAPI"
            dashboard = container "Dashboard" "Alert list, event detail, incidents and triage." "Next.js"
            db = container "Database" "Events, alerts, incidents, checkpoints, rejected lines, audit." "PostgreSQL 16" {
                tags "Database"
            }
        }

        # context
        attacker -> nginx "Sends requests and attacks"
        analyst -> dashboard "Investigates and triages"

        # lab
        simulator -> nginx "Legitimate traffic (HTTP)"
        attackkit -> nginx "Attack traffic (HTTP)"
        nginx -> bait "Proxies requests"
        nginx -> logvol "Writes JSON access log"

        logvol = container "nginx-logs volume" "Shared log file; mounted read-only by the collector." "Docker volume"
        lab -> logvol "writes"

        # siem internals
        collector -> logvol "Reads new lines (read-only)"
        collector -> db "Writes events, rejected lines, checkpoint (one transaction)" "SQL / siem_ingest"
        engine -> db "Reads events; writes alerts and incidents" "SQL / siem_engine"
        api -> db "Reads alerts/incidents/events; updates status; audits" "SQL / siem_api"
        dashboard -> api "Calls /api over the internal network" "HTTPS/JSON, cookie session"
        analyst -> dashboard "Signs in and triages"

        production = deploymentEnvironment "Local (Docker Compose)" {
            deploymentNode "Docker host" {
                deploymentNode "lab network 10.77.0.0/24" {
                    containerInstance nginx
                    containerInstance bait
                    containerInstance simulator
                    containerInstance attackkit
                }
                deploymentNode "siem network" {
                    containerInstance collector
                    containerInstance engine
                    containerInstance api
                    containerInstance dashboard
                    containerInstance db
                }
            }
        }
    }

    views {
        systemContext siem "Context" {
            include *
            autolayout lr
        }

        container siem "Containers" {
            include *
            autolayout lr
        }

        styles {
            element "Person" { shape person }
            element "External" { background #8b8b8b }
            element "Database" { shape cylinder }
            element "Core" { background #2b5fd9 color #ffffff }
            element "Container" { background #4a7adf color #ffffff }
        }

        theme default
    }
}
