class Faker:
    def __init__(self, *args, **kwargs):
        pass
    def ipv4_public(self):
        import random
        return f"198.51.100.{random.randint(1, 254)}"
    def user_agent(self):
        return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
