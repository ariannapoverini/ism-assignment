# Pampered Pets — Risk Management and Threat Tree Tool

This application is built to help Pampered Pets map out threats, see vulnerabilities, and calculate risk scores. The tool works in two distinct ways to review business risks: it looks at the financial Impact of a threat, or it tracks the Likelihood of an attack succeeding. These features directly support the business as it moves from its current setup to a new digital system.

## Threat Model JSON File Rules

The input file must be a single JSON object that represents the main threat scenario for Pampered Pets. Nodes are linked together using a `children` array to build out different attack paths.

### Node Fields

Every entry in your JSON threat file must include these standard fields:

- `id` — A unique short name or code used to track the specific component, asset, or threat.
- `label` — A clear description matching the real threats listed in the Pampered Pets risk matrices (such as "Intermingled Traffic", "SPOF", or "Market Attrition").
- `gate_type` — The rule defining how individual risks mix together. This must be written as `OR`, `AND`, or `LEAF`.
- `value` — The cost or loss number linked to that specific asset. Used when running the tool in MONETARY mode. Defaults to `0.0` if left blank.
- `probability` — The Likelihood number for the event, kept between `0.0` and `1.0`. Used when running the tool in PROBABILITY mode. Defaults to `0.0` if left blank.
- `children` — A list that holds the connecting branches of threats underneath. This is required for `OR` and `AND` gates, but must be empty or left out for a `LEAF`.

### Gate Rules

- `LEAF` — A basic threat item with no branches underneath. It holds the starting numbers (`value` and `probability`) used to find the final scores.
- `AND` — Means all the connected sub-threats must happen at the same time for the main threat to succeed.
- `OR` — Means any single sub-threat on its own is enough to trigger the main risk.

### Score Rules

The application loops through the connected branches to find the final numbers for the parent gates based on the mode you choose:

| Gate Type | MONETARY Mode | PROBABILITY Mode |
| :--- | :--- | :--- |
| `AND` | Highest Impact: Selects the maximum cost among the child nodes. Assumes that related steps do not push the total business cost past the worst-case component limit. | Combined Likelihood: Multiplies the child probability numbers together. Assumes steps must happen one after another for the attack to work. |
| `OR` | Added Costs: Sums the child costs together. Assumes independent threat paths add up to create a larger total financial risk to the store. | Total Likelihood: Calculates the chance that at least one independent threat path happens. |

---

### Example JSON Layout

```json
{
  "id": "CURRENT_RISK_ROOT",
  "label": "Pampered Pets — Risk Assessment: Current Operations",
  "gate_type": "OR",
  "children": [
    {
      "id": "WIFI_THREAT",
      "label": "Intermingled Traffic: Staff smartphones on business Wi-Fi expose transactions",
      "gate_type": "AND",
      "children": [
        {
          "id": "STAFF_PHONES",
          "label": "Staff smartphones connected to main business network",
          "gate_type": "LEAF",
          "value": 3000.00,
          "probability": 0.80
        },
        {
          "id": "SNIFFING_RISK",
          "label": "Transactions exposed to sniffing over unsecured traffic",
          "gate_type": "LEAF",
          "value": 1800.00,
          "probability": 0.85
        }
      ]
    },
    {
      "id": "MARKET_LOSS",
      "label": "Market Attrition: 33% customer loss to digital-ready competitors",
      "gate_type": "LEAF",
      "value": 9000.00,
      "probability": 0.33
    }
  ]
}
```

Ready-to-use risk files are located in the local folders:

- `inputs/pre_digitalisation.json` — Maps current operations, including Wi-Fi intermingled traffic, single point of failure (SPOF) on the POS PC, manual spreadsheets on legacy hardware, and market attrition.
- `inputs/post_digitalisation.json` — Maps the digital transformation scope using STRIDE categories like Spoofing account takeover, Tampering API injection, DoS downtime, and Information Disclosure cloud leaks.

---

## Running the Application

### Prerequisites
You only need Python 3.x installed on your computer.

### Execution Command
To start the program, open your command terminal, navigate into the main project folder, and run:

```bash
python main.py
```

---


## Operational Controls Guide

When you run the tool, it asks you to type in the path to your risk JSON file. It then totals up the scores and prints an executive summary list along with a text-based layout of your threat tree. You can control the screen using these options:

    Option 1: Toggle Assessment Mode — Switches the calculation layout instantly between the financial MONETARY view and the threat PROBABILITY view.

    Option 2: Modify Leaf Node Risk Scores — Lists your starting threat items. You can select a number to enter a new score and immediately see how a mitigation changes the total risk (such as adding VLANS, MFA, Encryption, or a 3-2-1 backup).

        Note: If you are in probability mode and type a full number like 75 instead of 0.75, the program fixes it automatically so it stays within valid rules.

    Option 3: Load Alternative Risk Modeling Profile — Switches your view to another file path so you can compare the old system (./inputs/pre_digitalisation.json) against the new digital setup (./inputs/post_digitalisation.json).

    Option 4: Terminate Session — Safely closes the program window.

---

## References

Mauri, L. and Damiani, E., 2022. Modeling threats to AI-ML systems using STRIDE. Sensors, 22(17) Available at: https://pureadmin.qub.ac.uk/ws/files/140549879/2017_STRIDE_based_threat_modeling_for_cyber_physical_systems.pdf

Schneier, B., 1999. Attack Trees: Modeling Security Threats. Dr. Dobb's Journal, 24(12), pp. 21–29 Available at: https://www.schneier.com/academic/archives/1999/12/attack_trees.html
