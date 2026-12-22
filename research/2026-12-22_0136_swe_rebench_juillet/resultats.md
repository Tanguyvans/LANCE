# Résultats de juillet 2026

[Méthode](README.md) · [Recalcul](tests.md) · [Grille](grille.md)

Les cinq premières colonnes chiffrées comptent les tâches résolues par indice sur 111. M3 est le nombre de succès sur les 333 premières tentatives cumulées (trois par tâche), P3 le nombre de tâches résolues au moins une fois parmi ces trois. M5 compte les succès sur 555, P5 les tâches résolues au moins une fois sur cinq et T5 celles réussies cinq fois. E3 additionne les triplets gagnants sur les 1 110 triplets possibles, dix par tâche.

## Environnement commun swelike

| Configuration | 0 | 1 | 2 | 3 | 4 | M3 | P3 | M5 | E3 | P5 | T5 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| fable-5 | 73 | 68 | 77 | 70 | 70 | 218 | 83 | 358 | 836 | 87 | 57 |
| grok-4.5 | 69 | 71 | 71 | 73 | 70 | 211 | 80 | 354 | 834 | 86 | 49 |
| opus-5 | 70 | 69 | 67 | 76 | 70 | 206 | 78 | 352 | 795 | 83 | 58 |
| glm-5.2 | 69 | 72 | 71 | 72 | 65 | 212 | 88 | 349 | 861 | 90 | 44 |
| gpt-5.6-sol | 68 | 68 | 72 | 63 | 75 | 208 | 84 | 346 | 835 | 88 | 47 |
| sonnet-5 | 63 | 65 | 64 | 64 | 59 | 192 | 79 | 315 | 774 | 83 | 43 |
| minimax-m3 | 49 | 50 | 55 | 55 | 53 | 154 | 69 | 262 | 722 | 77 | 23 |
| mimo-v2.5-pro | 50 | 51 | 53 | 51 | 53 | 154 | 69 | 258 | 676 | 73 | 30 |
| gpt-5.6-luna | 45 | 52 | 51 | 44 | 50 | 148 | 66 | 242 | 625 | 66 | 29 |
| deepseek-v4-pro | 43 | 47 | 49 | 42 | 42 | 139 | 65 | 223 | 649 | 71 | 15 |
| qwen3.6-27b | 31 | 37 | 30 | 40 | 35 | 98 | 54 | 173 | 556 | 64 | 12 |
| qwen3.6-35b-a3b | 26 | 26 | 29 | 26 | 30 | 81 | 41 | 137 | 417 | 48 | 9 |
| qwen3.5-35b-a3b | 23 | 18 | 20 | 18 | 16 | 61 | 37 | 95 | 350 | 41 | 4 |

## Interfaces distinctes, hors comparaison principale

| Configuration | 0 | 1 | 2 | 3 | 4 | M3 | P3 | M5 | E3 | P5 | T5 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| claude-code | 63 | 69 | 66 | 69 | 68 | 198 | 77 | 335 | 785 | 84 | 54 |
| codex | 68 | 67 | 60 | 64 | 63 | 195 | 75 | 322 | 761 | 81 | 47 |
| cursor | 60 | 57 | 59 | 55 | 56 | 176 | 71 | 287 | 690 | 73 | 41 |

## Comparaisons par paire dans swelike

Les égalités sont séparées des inversions strictes. Chaque ligne porte sur les mêmes paires, sauf le dernier contrôle qui écarte les mêmes tâches pour toutes les configurations.

| Critères | Ordre strict conservé | Inversion | Égalité initiale seule | Égalité finale seule | Deux égalités |
| --- | ---: | ---: | ---: | ---: | ---: |
| Indice 0 → P3 | 69 | 7 | 1 | 1 | 0 |
| M3 → P3 | 73 | 4 | 0 | 0 | 1 |
| M5 → E3 | 72 | 6 | 0 | 0 | 0 |
| M5 → P5 | 70 | 7 | 0 | 1 | 0 |
| E3 → P5 | 76 | 1 | 0 | 1 | 0 |
| M5 → P5 sur 108 tâches | 71 | 6 | 0 | 1 | 0 |

## Détail des inversions sur le panel complet

### Indice 0 → P3

- fable-5 devance glm-5.2 selon le premier critère, puis passe derrière.
- fable-5 devance gpt-5.6-sol selon le premier critère, puis passe derrière.
- opus-5 devance glm-5.2 selon le premier critère, puis passe derrière.
- grok-4.5 devance gpt-5.6-sol selon le premier critère, puis passe derrière.
- opus-5 devance gpt-5.6-sol selon le premier critère, puis passe derrière.
- opus-5 devance grok-4.5 selon le premier critère, puis passe derrière.
- opus-5 devance sonnet-5 selon le premier critère, puis passe derrière.

### M3 → P3

- fable-5 devance glm-5.2 selon le premier critère, puis passe derrière.
- fable-5 devance gpt-5.6-sol selon le premier critère, puis passe derrière.
- grok-4.5 devance gpt-5.6-sol selon le premier critère, puis passe derrière.
- opus-5 devance sonnet-5 selon le premier critère, puis passe derrière.

### M5 → E3

- gpt-5.6-luna devance deepseek-v4-pro selon le premier critère, puis passe derrière.
- fable-5 devance glm-5.2 selon le premier critère, puis passe derrière.
- grok-4.5 devance glm-5.2 selon le premier critère, puis passe derrière.
- opus-5 devance glm-5.2 selon le premier critère, puis passe derrière.
- grok-4.5 devance gpt-5.6-sol selon le premier critère, puis passe derrière.
- opus-5 devance gpt-5.6-sol selon le premier critère, puis passe derrière.

### M5 → P5

- gpt-5.6-luna devance deepseek-v4-pro selon le premier critère, puis passe derrière.
- fable-5 devance glm-5.2 selon le premier critère, puis passe derrière.
- fable-5 devance gpt-5.6-sol selon le premier critère, puis passe derrière.
- grok-4.5 devance glm-5.2 selon le premier critère, puis passe derrière.
- opus-5 devance glm-5.2 selon le premier critère, puis passe derrière.
- grok-4.5 devance gpt-5.6-sol selon le premier critère, puis passe derrière.
- opus-5 devance gpt-5.6-sol selon le premier critère, puis passe derrière.

### E3 → P5

- fable-5 devance gpt-5.6-sol selon le premier critère, puis passe derrière.

## Statuts prompt_too_long conservés comme échecs

- floci-io__floci-1021, qwen3.6-35b-a3b, indice 0
- ivov__lisette-491, qwen3.6-35b-a3b, indice 1
- mvanhorn__cli-printing-press-2086, qwen3.6-35b-a3b, indice 4
