# Hardware BOM (under $1,000)

Prices checked live on **2026-11-23 (America/New_York)**, US retail, before tax and shipping.
Memory prices are volatile right now (Raspberry Pi raised the 16GB Pi 5 to $385 on 2026-11-02:
https://www.tomshardware.com/raspberry-pi/16gb-raspberry-pi-5-hiked-to-usd385-more-than-triple-its-launch-price-makers-are-already-shifting-to-pico-esp32-for-small-projects-mini-pcs-for-more-ambitious-tasks),
so re-check before ordering.

## Primary build: Raspberry Pi 5 + AI HAT+ 2 (Hailo-10H): **$784.76**

| # | Part | Why | Price | Where (verified URL) |
|---|------|-----|------:|----------------------|
| 1 | Raspberry Pi 5, 8GB | Host CPU: runs the defensive-ai agent, Suricata/Zeek, the scanner | $175.00 | https://www.pishop.us/product/raspberry-pi-5-8gb/ |
| 2 | Raspberry Pi AI HAT+ 2 (Hailo-10H, 40 TOPS INT4, 8GB on-board RAM) | Runs the local LLM on its own RAM, so the Pi's 8GB stays free | $200.00 | https://www.pishop.us/product/raspberry-pi-ai-hat-2/ |
| 3 | Raspberry Pi Active Cooler | Always-on thermal headroom | $12.95 | https://www.pishop.us/product/raspberry-pi-active-cooler/ |
| 4 | Raspberry Pi 27W USB-C PSU | Official 5V/5A supply (HAT + USB SSD load) | $12.95 | https://www.pishop.us/product/raspberry-pi-27w-usb-c-power-supply-black-us/ |
| 5 | HighPi Pro 5S case | Listed by PiShop as an AI HAT+ 2 "essential extra" and used in its AI HAT+ 2 starter kit | $10.95 | https://www.pishop.us/product/highpi-pro-5s-case-for-raspberry-pi-5/ |
| 6 | Official Raspberry Pi microSD A2 128GB | Boot / OS (read-mostly) | $37.95 | https://www.pishop.us/product/official-raspberry-pi-microsd-card-a2-v30-128gb-blank/ |
| 7 | Samsung T7 1TB USB 3.2 SSD | Logs, PCAP ring buffer, offline mirrors (USB, because the HAT uses the Pi's only PCIe lane) | $229.99 | https://ssd.live/ssds/samsung-t7-1tb-portable-ssd (Amazon/B&H listing; Best Buy/Newegg $259.99) |
| 8 | TP-Link UE300 USB 3.0 gigabit adapter | Second NIC: one port for management, one for the mirrored (SPAN) traffic | $7.99 | https://www.bhphotovideo.com/c/product/1541534-REG/tp_link_ue300_usb_3_0_to_gigabit.html |
| 9 | TP-Link TL-SG105E 5-port managed switch | Port mirroring feeds the box a copy of network traffic | $26.99 | https://www.microcenter.com/product/713046/tp-link-tl-sg105e-5-port-gigabit-easy-smart-switch |
| 10 | APC Back-UPS 425VA (BE425M) | Always-on: rides through power blips | $69.99 | https://www.cdw.com/product/apc-back-ups-425va-120v-6-nema-outlets-2-surge-battery-not-user-replac/4291050 |
| | **Total** | | **$784.76** | |

**Upgrade option:** a Pi 5 **16GB** ($385.00, https://www.pishop.us/product/raspberry-pi-5-16gb/) instead of 8GB
raises the total to **$994.76**. That is still under $1,000 before tax, but tax or shipping can push it over.

**Local AI on this build (assumption: Raspberry Pi's standard Hailo GenAI 5.1.1 install).** hailo-ollama serves
Hailo-compiled models only: Qwen2 1.5B, Qwen2.5-Instruct 1.5B, Qwen2.5-Coder 1.5B, DeepSeek-R1-Distill-Qwen 1.5B and
Llama 3.2 3B. You cannot load arbitrary GGUF files
(https://github.com/raspberrypi/documentation/blob/master/documentation/asciidoc/computers/ai/getting-started.adoc,
https://www.raspberrypi.com/news/introducing-the-raspberry-pi-ai-hat-plus-2-generative-ai-on-raspberry-pi-5/).
The defensive-ai CLI does **not** need an LLM to work. The model is optional and only writes the plain-language summaries.

## x86 mini-PC alternative

| Option | Box | Box price | + switch + UPS | Total | Source |
|--------|-----|---------:|---------------:|------:|--------|
| A (in stock) | Beelink EQi13, i5-13420H, 16GB, 500GB, **dual 2.5G LAN** (no USB NIC needed) | $539.00 | $96.98 | **$635.98** | https://www.bee-link.com/products/beelink-eqi13 |
| B (pre-order) | Beelink EQR6, Ryzen 5 6600H, 24GB, 500GB, dual 2.5G LAN | $499.00 | $96.98 | **$595.98** | https://www.bee-link.com/products/beelink-eqr6 |
| C (out of stock on 2026-11-23) | Minisforum UM890 Pro, Ryzen 9 8945HS, 32GB, 1TB | $823.90 | $96.98 | **$920.88** | https://www.minisforum.com/products/minisforum-um890-pro |

On x86, use llama.cpp (https://github.com/ggml-org/llama.cpp, free, MIT) with 3B–8B GGUF Q4 models on the CPU.
16GB of RAM is enough for one 7–8B Q4 model plus the sensor stack, and 24–32GB gives more headroom.

## Wiring

`internet/WAN router -> TL-SG105E (port 1 mirrors to port 5) -> LAN devices`; box NIC A = management (static IP,
no default route once air-gapped), box NIC B = SPAN port 5 (no IP, promiscuous, receive-only).
