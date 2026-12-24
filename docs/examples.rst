Simple test
------------

Ensure your device works with this simple test.

.. literalinclude:: ../examples/atecc_simpletest.py
    :caption: examples/atecc_simpletest.py
    :linenos:

HMAC and PBKDF2
---------------

Calculates with a key that is in the RAM of the chip, or in a slot.

.. literalinclude:: ../examples/atecc_hmac.py
    :caption: examples/atecc_hmac.py
    :linenos:

AES-GCM
-------

Encrypts a message and protects it against changes.

.. literalinclude:: ../examples/atecc_aes_gcm.py
    :caption: examples/atecc_aes_gcm.py
    :linenos:
