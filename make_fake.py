import os
import secrets
import string

os.makedirs("compare-test", exist_ok=True)
chars = string.ascii_letters + string.digits
token = "ghp_" + "".join(secrets.choice(chars) for _ in range(36))

with open("compare-test/app.py", "w") as file:
    file.write(f'zebra = "{token}"\n')