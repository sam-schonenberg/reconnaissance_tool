import re

class DomainValidator:
    @staticmethod
    def is_valid_domain(domain):
        pattern = r'^[a-zA-Z0-9][a-zA-Z0-9-]{1,61}[a-zA-Z0-9]\.[a-zA-Z]{2,}$'
        return re.match(pattern, domain.lower()) is not None