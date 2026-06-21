from medishield_proxy import MediShieldProxy

tests = [
    # The exact sentence the user complained about
    "Genius from Harare is suffering from malaria.",
    # More natural language variants
    "Chipo from Bulawayo came to the clinic with fever and headache.",
    "Ibrahim Diallo, 45 yrs old, from Nairobi. He has diabetes. Contact: +254 712 345 678",
    "Farai Moyo (F, 28) was seen at the Beit Bridge clinic. She has asthma. ID: 55-9876543-B-22. Email: farai.moyo@gmail.com",
    # Fully unstructured
    "Wanjiku, a 32-year-old female from Kibera, presented on 15/06/2026 with persistent fever.",
    # Structured
    "Patient: Tinashe Ndlovu. Age: 54. Gender: Male. National ID: 63-1234567-X-89. Location: Highfield Township, Harare. Payment ID: MED-88492X.",
]

for i, text in enumerate(tests):
    p = MediShieldProxy()
    masked = p.intercept_and_mask(text)
    print(f"\nTEST {i+1}: {text}")
    print(f"MASKED : {masked}")
    print(f"CATS   : {p.get_detected_categories()}")
    restored = p.reidentify(masked)
    print(f"RESTORED: {restored}")
    print(f"PASS : {restored == text}")
