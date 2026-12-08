
class RuleRegistry:
    def __init__(self):
        self.rules = {}

    def register(self, rule_id, function):
        if rule_id in self.rules:
            raise ValueError(f"Duplicate rule: {rule_id}")

        self.rules[rule_id] = function

    def run(self, context):
        findings = []

        for rule_id, function in self.rules.items():
            try:
                result = function(context)

                if result:
                    findings.extend(result)

            except Exception as error:
                print(f"[!] Rule {rule_id} failed: {error}")

        return findings

    def count(self):
        return len(self.rules)


registry = RuleRegistry()
