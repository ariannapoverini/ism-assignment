"""
Pampered Pets — Risk Management and Threat Tree Tool.
Built for the small team operational setup and digital transformation scope.

Score Rules:
    - PROBABILITY: AND Gate = Combined Likelihood; OR Gate = Total Likelihood.
    - MONETARY: AND Gate = Highest Impact; OR Gate = Added Costs.
"""

import json


class ThreatTreeTool:
    """Tracks threats, reads threat JSON files, and totals up risk scores."""

    def __init__(self):
        self.nodes_dict = {}
        self.root_id = None

    def load_and_build(self, filepath: str):
        """Loads risk files and maps out the connected paths in memory."""
        with open(filepath, "r") as f:
            data = json.load(f)

        self.root_id = data["id"]
        self.nodes_dict.clear()
        self._parse_node(data)

    def _parse_node(self, node: dict):
        """Loops through threat entries, gates, and starting numbers."""
        node_id = node["id"]
        self.nodes_dict[node_id] = {
            "label": node["label"],
            "gate_type": node["gate_type"].upper(),
            "value": float(node.get("value", 0.0)),
            "probability": float(node.get("probability", 0.0)),
            "final_score": 0.0,
            "children_ids": [child["id"] for child in node.get("children", [])],
        }
        for child in node.get("children", []):
            self._parse_node(child)

    @staticmethod
    def leaf_input(node: dict, mode: str) -> float:
        """Selects target number based on the chosen risk view mode."""
        return node["probability"] if mode == "PROBABILITY" else node["value"]

    def calculate_scores(self, node_id: str, mode: str) -> float:
        """Loops through connected branches to find final scores based on gate rules."""
        node = self.nodes_dict[node_id]

        if node["gate_type"] == "LEAF":
            leaf_value = self.leaf_input(node, mode)
            node["final_score"] = leaf_value
            return leaf_value

        child_values = [
            self.calculate_scores(cid, mode) for cid in node["children_ids"]
        ]

        if mode == "PROBABILITY":
            if node["gate_type"] == "AND":
                # Combined Likelihood: Multiplies child probability numbers together
                prod = 1.0
                for val in child_values:
                    prod *= val
                node["final_score"] = prod
            elif node["gate_type"] == "OR":
                # Total Likelihood: Chance that at least one independent path happens
                prod = 1.0
                for val in child_values:
                    prod *= 1.0 - val
                node["final_score"] = 1.0 - prod

        elif mode == "MONETARY":
            if node["gate_type"] == "AND":
                # Highest Impact: Selects the maximum cost among child nodes
                node["final_score"] = (
                    max(child_values) if child_values else 0.0
                )
            elif node["gate_type"] == "OR":
                # Added Costs: Sums child costs together for total risk
                node["final_score"] = sum(child_values)

        return node["final_score"]

    @staticmethod
    def format_value(value: float, mode: str) -> str:
        """Formats numbers to match standard layout types cleanly."""
        if mode == "MONETARY":
            return f"£{value:,.2f}"
        return f"{value:.2%}"

    def print_executive_summary(self, mode: str, source_file: str = ""):
        """Prints out the total threat assessment rating list for Pampered Pets."""
        root = self.nodes_dict[self.root_id]
        overall = root["final_score"]

        print("\n" + "=" * 70)
        print("PAMPERED PETS — EXECUTIVE THREAT ASSESSMENT SUMMARY")
        print("=" * 70)
        if source_file:
            print(f" Risk File Path:       {source_file}")
        print(f" Target Scenario:      {root['label']}")

        if mode == "MONETARY":
            print("Assessment Mode:      Financial Impact and Exposure")
            print(f"Overall Threat Rating: {self.format_value(overall, mode)}")
        else:
            print("Assessment Mode:      Probability of Attack Success & Threat Likelihood")
            print(f"Overall Threat Rating: {self.format_value(overall, mode)}")

        children = [
            (
                self.nodes_dict[cid]["label"],
                self.nodes_dict[cid]["final_score"],
            )
            for cid in root["children_ids"]
        ]
        children.sort(key=lambda item: item[1], reverse=True)

        if children:
            print("\n Primary threat vectors (ranked by impact):")
            for rank, (label, value) in enumerate(children, 1):
                print(f"  {rank}. {label} — {self.format_value(value, mode)}")

        print("-" * 70)

    def print_ascii_tree(
        self,
        node_id: str,
        prefix: str = "",
        is_last: bool = True,
        mode: str = "MONETARY",
    ):
        """Prints a visual text-based layout of your threat tree branches."""
        node = self.nodes_dict[node_id]
        agg_val = node["final_score"]
        fmt = self.format_value(agg_val, mode)

        marker = "└── " if is_last else "├── "
        print(
            f"{prefix}{marker}{node['label']} ({node_id}) [{node['gate_type']}] -> Score: {fmt}"
        )

        child_prefix = prefix + ("    " if is_last else "│   ")
        children = node["children_ids"]

        for i, cid in enumerate(children):
            self.print_ascii_tree(
                cid, child_prefix, i == len(children) - 1, mode
            )


class CommandLineInterface:
    """Controls menu screens to change modes and input new scores to check mitigations."""

    def __init__(self):
        self.tool = ThreatTreeTool()
        self.current_mode = "MONETARY"
        self.current_file = ""

    def _load_model(self) -> bool:
        """Asks for file paths to load Pampered Pets threat profiles."""
        filename = input("Enter path to risk modeling configuration JSON file: ").strip()
        try:
            self.tool.load_and_build(filename)
            self.current_file = filename
            return True
        except Exception as e:
            print(f"Error loading threat file: {str(e)}\n")
            return False

    def run(self):
        """Runs the main choices loop for risk review and mitigation checks."""
        print("-" * 70)
        print("Pampered Pets — Risk Management and Threat Tree Tool")
        print("-" * 70)

        while True:
            if self._load_model():
                break

        while True:
            self.tool.calculate_scores(self.tool.root_id, self.current_mode)
            self.tool.print_executive_summary(
                self.current_mode, self.current_file
            )

            print("\n" + "-" * 50)
            print(f" RISK ARCHITECTURE LAYOUT (Mode: {self.current_mode})")
            print("-" * 50)
            self.tool.print_ascii_tree(
                self.tool.root_id, mode=self.current_mode
            )
            print("-" * 50 + "\n")

            print("Operational Controls:")
            print(" 1. Toggle Assessment Mode (MONETARY Impact <-> PROBABILITY Likelihood)")
            print(" 2. Modify Leaf Node Risk Scores (Simulate Mitigations)")
            print(" 3. Load Alternative Risk Modeling Profile (Pre/Post-Digitalisation)")
            print(" 4. Terminate Session")

            choice = input("\nSelect operation [1-4]: ").strip()

            if choice == "1":
                self.current_mode = (
                    "PROBABILITY"
                    if self.current_mode == "MONETARY"
                    else "MONETARY"
                )
            elif choice == "2":
                self._modify_leaf_values()
            elif choice == "3":
                while True:
                    if self._load_model():
                        break
            elif choice == "4":
                print("Session terminated safely.")
                break
            else:
                print("Invalid selection. Input integers 1 through 4 only.")

    def _modify_leaf_values(self):
        """Changes starting threat items to see how mitigations fix total risk scores."""
        leaves = [
            nid
            for nid, data in self.tool.nodes_dict.items()
            if data["gate_type"] == "LEAF"
        ]
        field = "probability" if self.current_mode == "PROBABILITY" else "value"
        field_label = (
            "Likelihood Score (0.0 - 1.0)"
            if self.current_mode == "PROBABILITY"
            else "Impact Exposure (Currency Units)"
        )

        print(f"\nModifiable Leaf Nodes ({field_label}):")
        for idx, nid in enumerate(leaves, 1):
            data = self.tool.nodes_dict[nid]
            raw_val = data.get(field, 0.0)
            current = ThreatTreeTool.format_value(raw_val, self.current_mode)
            print(f"  {idx}. {data['label']} ({nid}) -> Baseline: {current}")

        try:
            selection = (
                input("\nSelect target number to modify (or 'c' to cancel): ")
                .strip()
            )
            if selection.lower() == "c":
                return

            selection_idx = int(selection) - 1
            if not (0 <= selection_idx < len(leaves)):
                print("Input out of baseline scope.")
                return

            target_id = leaves[selection_idx]
            new_val_raw = input(
                f"Enter new score for threat component [{target_id}]: "
            ).strip()

            if self.current_mode == "PROBABILITY" and new_val_raw.endswith("%"):
                new_val = float(new_val_raw.replace("%", "")) / 100.0
            else:
                new_val = float(new_val_raw)
                # Fixes entry error if user types full number instead of decimal
                if self.current_mode == "PROBABILITY" and new_val > 1.0:
                    new_val = new_val / 100.0

            if self.current_mode == "PROBABILITY" and not (
                0.0 <= new_val <= 1.0
            ):
                print("Validation Error: Probability numbers must stay between 0.0 and 1.0")
                return

            self.tool.nodes_dict[target_id][field] = new_val
            print(
                f"Baseline modified successfully. [{target_id}] recalculated to "
                f"{ThreatTreeTool.format_value(new_val, self.current_mode)}."
            )

            self.tool.calculate_scores(self.tool.root_id, self.current_mode)

        except ValueError:
            print("Value Error: Numerical formats only")


if __name__ == "__main__":
    app = CommandLineInterface()
    app.run()
