class Text(str):
    def __new__(cls, s: str, style: str | None = None):
        return str.__new__(cls, s)
