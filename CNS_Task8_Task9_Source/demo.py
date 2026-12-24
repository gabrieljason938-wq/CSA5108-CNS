"""Hide a report in the synthetic scan and recover it. Run: python demo.py"""
from src import stego
from src.imaging import phantom, quality

report = "Patient ID: MRN-2026-004571. Impression: 9 mm nodule, follow up in 3 months."
image, body = phantom()
stego_image = stego.embed(image, report, "change-this-password")
print("Recovered:", stego.extract(stego_image, "change-this-password"))
print("Quality  :", quality(image, stego_image))
