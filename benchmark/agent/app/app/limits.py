class _Limiter:
    def limit(self, rule: str):
        def wrap(fn):
            return fn
        return wrap


limiter = _Limiter()
