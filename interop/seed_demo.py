#!/usr/bin/env python3
"""Fills a demo mailbox with varied sample mail over SMTP.

Usage: interop/seed_demo.py HOST RECIPIENT [--port 25]
Standard library only. Uses STARTTLS when offered, without verifying the
certificate, because demo servers use self-signed ones.
"""

import argparse
import smtplib
import ssl
import struct
import zlib
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

PEOPLE = [
    ("Lucía Fernández", "lucia@finanzas.example"),
    ("Marcus Webb", "marcus@northwind.example"),
    ("Equipo de Soporte", "soporte@proveedor.example"),
    ("Aiko Tanaka", "aiko@design.example"),
    ("Carlos Méndez", "carlos@ventas.example"),
    ("Priya Raman", "priya@cloudops.example"),
    ("Sofía Navarro", "sofia@rrhh.example"),
    ("Daniel Okafor", "daniel@partners.example"),
]

PLAIN = [
    ("Reunión del lunes", "Hola,\n\n¿Podemos mover la reunión del lunes a las 10:00? "
     "Tengo un conflicto a las 9.\n\nGracias,\nLucía"),
    ("Q4 budget review", "Hi,\n\nAttached are my notes for the Q4 budget review. "
     "The main open item is the hosting line, which is 12% over plan.\n\nMarcus"),
    ("Re: Propuesta de diseño", "Me gusta la segunda opción, sobre todo la paleta.\n"
     "¿Puedes enviarme las variantes en modo oscuro?\n\nAiko"),
    ("Contrato firmado", "Buenas noticias: el cliente firmó el contrato anual.\n"
     "Empezamos la implementación el día 1.\n\nCarlos"),
    ("Incident report: storage latency", "Summary: p99 latency on the storage tier "
     "rose to 450 ms between 02:10 and 02:40 UTC.\nRoot cause: a failed disk in "
     "rack 4 triggered a rebuild.\nNo data loss. Follow-ups are in the ticket.\n\nPriya"),
    ("Vacaciones de diciembre", "Recordatorio: el plazo para pedir vacaciones de "
     "diciembre termina el viernes.\n\nSofía, Recursos Humanos"),
    ("Partnership next steps", "Thanks for the call today. As agreed, I'll send the "
     "draft agreement by Thursday.\n\nBest,\nDaniel"),
    ("Factura pendiente", "Le recordamos que la factura 2026-0187 vence el día 30."
     "\n\nDepartamento de Finanzas"),
    ("Coffee next week?", "Are you around next week? I'd love to catch up.\n\nAiko"),
    ("Actualización del proyecto", "Estado: verde. Terminamos la migración de la "
     "base de datos y pasamos todas las pruebas.\n\nCarlos"),
]

NEWSLETTER = """<!doctype html><html><head><style>
body {{ font-family: Georgia, serif; background: #f4f1ea; margin: 0; }}
.wrap {{ max-width: 600px; margin: 0 auto; background: #fff; padding: 24px; }}
h1 {{ color: #8a3b12; font-size: 26px; }}
.cta {{ display: inline-block; background: #8a3b12; color: #fff; padding: 10px 18px;
        border-radius: 6px; text-decoration: none; }}
</style></head><body><div class="wrap">
<img src="https://tracker.example/pixel.gif?u=123" width="1" height="1" alt="">
<img src="https://cdn.example/banner.jpg" alt="Banner" width="560">
<h1>{title}</h1><p>{body}</p>
<p><a class="cta" href="https://news.example/read">{cta}</a></p>
<p style="color:#888;font-size:12px">{footer}</p></div></body></html>"""

NEWSLETTERS = [
    ("El boletín del viernes: novedades de producto", "Novedades de noviembre",
     "Este mes lanzamos la búsqueda instantánea y el modo oscuro.", "Leer más",
     "Recibes este correo porque te suscribiste."),
    ("Weekly digest: 5 articles you missed", "Your weekly digest",
     "Distributed systems, Rust async patterns and a deep dive on IMAP.",
     "Read the digest", "You are receiving this because you subscribed."),
    ("Oferta exclusiva para clientes", "30% de descuento",
     "Solo hasta el domingo en todos los planes anuales.", "Ver la oferta",
     "Para darte de baja, responde a este correo."),
]


def png(color):
    """A tiny valid PNG, so the attachment is a real image."""
    def chunk(kind, data):
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))
    raw = b"".join(b"\x00" + bytes(color) * 16 for _ in range(16))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 16, 16, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


PDF = (b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
       b"2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n"
       b"3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 100]>>endobj\n"
       b"trailer<</Root 1 0 R>>\n%%EOF\n")


def messages(recipient):
    hours = 0
    for i, (subject, body) in enumerate(PLAIN):
        name, address = PEOPLE[i % len(PEOPLE)]
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = f"{name} <{address}>", recipient, subject
        msg.set_content(body)
        if subject.startswith("Q4"):
            msg.add_attachment(PDF, maintype="application", subtype="pdf",
                               filename="q4-budget-notes.pdf")
        if "diseño" in subject:
            msg.add_attachment(png((200, 90, 40)), maintype="image", subtype="png",
                               filename="variante-oscura.png")
        hours += 5
        yield msg, hours
    for subject, title, body, cta, footer in NEWSLETTERS:
        msg = EmailMessage()
        msg["From"] = "Novedades <news@news.example>"
        msg["To"], msg["Subject"] = recipient, subject
        msg.set_content(f"{title}\n\n{body}\n\n{cta}: https://news.example/read")
        msg.add_alternative(NEWSLETTER.format(title=title, body=body, cta=cta,
                                              footer=footer), subtype="html")
        hours += 9
        yield msg, hours


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("host")
    parser.add_argument("recipient")
    parser.add_argument("--port", type=int, default=25)
    args = parser.parse_args()

    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    count = 0
    with smtplib.SMTP(args.host, args.port, local_hostname="seed.example", timeout=30) as smtp:
        smtp.ehlo()
        if smtp.has_extn("starttls"):
            smtp.starttls(context=context)
            smtp.ehlo()
        for msg, hours_ago in messages(args.recipient):
            msg["Date"] = formatdate(timeval=None, localtime=False)
            msg["Message-ID"] = make_msgid(domain="seed.example")
            smtp.send_message(msg, from_addr=msg["From"].split("<")[-1].rstrip(">"),
                              to_addrs=[args.recipient])
            count += 1
    print(f"sent {count} messages to {args.recipient}")


if __name__ == "__main__":
    main()
