# L’interro a fuité · TP4
**Akatsuki · Équipe 1**

Seule l’empreinte **BASILIC** (équipe 18) dépasse le seuil strict de **0,60**. Son score atteint 0,664454 après une rotation de −42° de la trace USB.

## Le piège du faux jumeau

PEUPLIER (équipe 40), présent dans le carnet initial, arrive deuxième sur 49. C’est le candidat le plus plausible au rôle de faux jumeau. Son score de 0,354928 reste inférieur au seuil. Retenir le meilleur résultat du carnet aurait donc donné une mauvaise clé. Conclure à un faux doigt aurait aussi été prématuré puisque le carnet excluait le coupable. Le dossier complet permet de trancher avec un écart de 0,309526 entre les deux premiers.

## Localisation

Le cadre rouge délimite les 150 × 150 pixels comparés sur l’original, à partir de la colonne 84 et de la ligne 206. Il représente le centre de la trace après rotation.

![Empreinte BASILIC (équipe 18) : zone où la trace a été prise](zone.png)

Le même cadre, à l’échelle et avec ses coordonnées :

![Localisation à l’échelle](zone.svg)

## Méthode et résultat

Le programme réduit de moitié les images en niveaux de gris. Pour chacune des 41 rotations de −60° à +60° par pas de 3°, il extrait la moitié centrale de la largeur et de la hauteur afin de limiter l’influence du fond gris. OpenCV déplace ce motif sur chaque empreinte et conserve la corrélation normalisée maximale (TM_CCOEFF_NORMED).

Le nom du fichier retenu fournit la clé de Vigenère. Seules les lettres de A à Z font avancer la clé.

> MON TAUX DE FAUSSE ACCEPTATION EST DE ZERO  
> POUR CETTE DEMANDE : AUCUN SUJET POUR VOUS.  
> LE CODE EST █████████.

Le code est masqué ici : il a été saisi sur la plateforme. `enquete.py` l’affiche en entier.

## Reproduire la comparaison

Avec Python 3 et OpenCV (`python -m pip install opencv-python`), placer la trace `ymleauai.png` et le dossier extrait `empreintes_TP4_equipes` dans Downloads du profil utilisateur. Exécuter `python enquete.py` pour afficher le message et régénérer zone.png et scores.md.

## Classement des 49 empreintes

| Rang | Clé | Score | Rotation de la trace |
| ---: | --- | ---: | ---: |
| 1 | BASILIC | 0.664454 | -42° |
| 2 | PEUPLIER | 0.354928 | -21° |
| 3 | CERISIER | 0.311117 | -15° |
| 4 | ANIS | 0.309733 | -18° |
| 5 | BOULEAU | 0.304909 | -51° |
| 6 | ROMARIN | 0.304044 | -51° |
| 7 | MIMOSA | 0.297172 | -42° |
| 8 | PIVOINE | 0.296947 | -27° |
| 9 | PIMENT | 0.290017 | -6° |
| 10 | MELEZE | 0.288036 | -42° |
| 11 | BAMBOU | 0.285728 | -36° |
| 12 | GINGEMBRE | 0.284497 | -36° |
| 13 | MYRTILLE | 0.281025 | -30° |
| 14 | CANNELLE | 0.280801 | -36° |
| 15 | VANILLE | 0.280634 | -21° |
| 16 | FUSAIN | 0.279171 | -18° |
| 17 | ACACIA | 0.278143 | -36° |
| 18 | NOISETTE | 0.278115 | -36° |
| 19 | PLATANE | 0.276091 | -30° |
| 20 | CYPRES | 0.268110 | -54° |
| 21 | ORCHIDEE | 0.263437 | -9° |
| 22 | CUMIN | 0.262801 | 21° |
| 23 | MENTHE | 0.260399 | -45° |
| 24 | TILLEUL | 0.257979 | -24° |
| 25 | COTON | 0.255524 | -18° |
| 26 | CITRON | 0.255326 | -60° |
| 27 | TAMARIN | 0.255290 | 15° |
| 28 | ORANGER | 0.254820 | -60° |
| 29 | MUSCADE | 0.252846 | -54° |
| 30 | OLIVIER | 0.251070 | 15° |
| 31 | POIVRIER | 0.243269 | -45° |
| 32 | GLYCINE | 0.241204 | -54° |
| 33 | LILAS | 0.241067 | -57° |
| 34 | TULIPE | 0.238366 | -48° |
| 35 | CORIANDRE | 0.217157 | -21° |
| 36 | NOYER | 0.216121 | -57° |
| 37 | ERABLE | 0.215867 | 45° |
| 38 | FRAMBOISE | 0.215411 | -60° |
| 39 | SAFRAN | 0.215033 | -51° |
| 40 | HETRE | 0.212674 | 39° |
| 41 | AMANDE | 0.212074 | 0° |
| 42 | EBENE | 0.211003 | 60° |
| 43 | FIGUIER | 0.209951 | 60° |
| 44 | SEQUOIA | 0.206056 | -60° |
| 45 | PECHER | 0.203984 | 42° |
| 46 | LAVANDE | 0.200693 | 45° |
| 47 | CHENE | 0.199798 | -54° |
| 48 | JASMIN | 0.199660 | 0° |
| 49 | SAPIN | 0.193284 | 45° |

