class MockLogger:
    def __init__(self, name=None):
        self.name = name or "root"
    def info(self, msg, *args, **kwargs):
        print(f"[INFO] {self.name}: {msg} {kwargs if kwargs else ''}")
    def warning(self, msg, *args, **kwargs):
        print(f"[WARN] {self.name}: {msg} {kwargs if kwargs else ''}")
    def error(self, msg, *args, **kwargs):
        print(f"[ERROR] {self.name}: {msg} {kwargs if kwargs else ''}")
    def debug(self, msg, *args, **kwargs):
        print(f"[DEBUG] {self.name}: {msg} {kwargs if kwargs else ''}")
    def exception(self, msg, *args, **kwargs):
        print(f"[EXCP] {self.name}: {msg} {kwargs if kwargs else ''}")

def get_logger(name=None):
    return MockLogger(name)
