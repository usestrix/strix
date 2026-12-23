"""The native window of ``amberowl app``.

It lives outside ``strix.interface``, whose import loads the scan engine: the window is a
process of its own that only talks to the scan and should open fast.
"""
