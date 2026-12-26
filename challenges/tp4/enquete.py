from pathlib import Path
import cv2

base = Path.home() / "Downloads"
out = Path(__file__).resolve().parent
trace = cv2.imread(str(base / "ymleauai.png"), 0)
files = list((base / "empreintes_TP4_equipes").glob("*.png"))
if len(files) != 49 or trace is None:
    raise SystemExit("Vérifier la trace et les 49 fichiers du dossier de police.")

def comparer(trace, fichier):
    t = cv2.resize(trace, None, fx=.5, fy=.5)
    e = cv2.resize(cv2.imread(str(fichier), 0), None, fx=.5, fy=.5)
    h, w = t.shape
    essais = []
    for angle in range(-60, 61, 3):
        m = cv2.getRotationMatrix2D((w/2, h/2), angle, 1)
        r = cv2.warpAffine(t, m, (w,h), borderMode=cv2.BORDER_REPLICATE)
        centre = r[h//4:3*h//4, w//4:3*w//4]
        res = cv2.matchTemplate(e, centre, cv2.TM_CCOEFF_NORMED)
        _, score, _, (x,y) = cv2.minMaxLoc(res)
        essais.append((score, angle, 2*x, 2*y))
    score, angle, x, y = max(essais)
    return score, fichier.stem, angle, x, y

scores = sorted((comparer(trace, f) for f in files), reverse=True)
print(scores[:4])

def dechiffrer(texte, cle):
    resultat = []
    i = 0
    for c in texte:
        if 'A' <= c <= 'Z':
            c = chr(65 + (ord(c) - ord(cle[i % len(cle)])) % 26)
            i += 1
        resultat.append(c)
    return ''.join(resultat)

message = """NOF BLCZ EE XIFAUF AUKPXVBTAWY MUU DW HPZQ
QOMZ NMVUE VMXIPEE : SCNCP TUBME XQVR NWFA.
NF CGLP MUU CGCCOGUTW."""
score, cle, angle, x, y = scores[0]
if score <= .60:
    raise SystemExit("INCONNU")
print(dechiffrer(message, cle))
image = cv2.imread(str(base / "empreintes_TP4_equipes" / (cle + ".png")))
cv2.rectangle(image, (x,y), (x+149,y+149), (32,45,220), 3)
cv2.imwrite(str(out / "zone.png"), image)
with (out / "scores.md").open("w", encoding="utf-8") as f:
    for rang, (val, nom, a, _, _) in enumerate(scores, 1):
        print(f"| {rang} | {nom} | {val:.6f} | {a}° |", file=f)
