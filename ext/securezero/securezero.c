#include <Python.h>

static PyObject *secure_zeroize(PyObject *self, PyObject *args) {
    PyObject *ba;
    if (!PyArg_ParseTuple(args, "O", &ba))
        return NULL;
    if (!PyByteArray_Check(ba)) {
        PyErr_SetString(PyExc_TypeError, "expected bytearray");
        return NULL;
    }
    char *buf = PyByteArray_AS_STRING(ba);
    Py_ssize_t len = PyByteArray_GET_SIZE(ba);
    volatile unsigned char *p = (volatile unsigned char *)buf;
    while (len--) {
        *p++ = 0;
    }
    Py_RETURN_NONE;
}

static PyMethodDef SecureZeroMethods[] = {
    {"zeroize", secure_zeroize, METH_VARARGS, "Zeroize a bytearray in-place using volatile writes."},
    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef securezeromodule = {
    PyModuleDef_HEAD_INIT,
    "securezero",
    "Minimal secure zeroization helper (C extension)",
    -1,
    SecureZeroMethods
};

PyMODINIT_FUNC PyInit_securezero(void) {
    return PyModule_Create(&securezeromodule);
}
