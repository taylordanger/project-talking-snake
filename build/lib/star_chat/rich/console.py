class Console:
    def __init__(self, markup: bool = False):
        self._markup = markup

    def print(self, *args, **kwargs):
        print(*args)

    def clear(self):
        pass

    def input(self, prompt: str = "> ") -> str:
        try:
            return input(prompt)
        except EOFError:
            return ""
