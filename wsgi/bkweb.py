# SPDX-License-Identifier: MIT

import functools
import os
import pathlib
import re
import textwrap
import urllib.request

import badkeys
from msgs import msgs


@functools.cache
def htmltop():
    htmlfile = os.path.join(os.path.realpath(os.path.dirname(__file__)), "fragments/_top.html")
    if os.path.exists(htmlfile):
        return pathlib.Path(htmlfile).read_text()
    return "<!DOCTYPE html><html><head><title>Results</title></head><body>"


@functools.cache
def htmlbottom():
    htmlfile = os.path.join(os.path.realpath(os.path.dirname(__file__)), "fragments/_bottom.html")
    if os.path.exists(htmlfile):
        return pathlib.Path(htmlfile).read_text()
    return "</body></html>"


regt = (b"-----BEGIN[A-Z ]{0,5} PRIVATE KEY-----[0-9A-Za-z/+=\n]{1,10000}?"
        b"-----END[A-Z ]{0,5} PRIVATE KEY-----")
kreg = re.compile(regt, flags=re.MULTILINE | re.DOTALL)


def printblkey(rawurl, niceurl):
    try:
        keydata = urllib.request.urlopen(rawurl).read(10000)
        k = kreg.search(keydata)
        if k:
            key = k[0].decode()
            xhtml = "<br>The private key is:<br>"
            xhtml += f"<textarea disabled='disabled' class='keyout'>{key}</textarea>"
        else:
            xhtml = "<br>We tried to get the private key, but an error occured.<br>"
            xhtml += f"Private key not found in {rawurl}<br>"
    except urllib.error.HTTPError:
        xhtml = "<br>We tried to get the private key, but an error occured.<br>"
        xhtml += f"HTTP error with {rawurl}<br>"

    xhtml += f"<br>You can find the <a href='{niceurl}'>private key here</a>."
    return xhtml


def fancyhex(i):
    h = f"{i:02x}"
    if len(h) % 2 == 1:
        h = f"0{h}"
    h = ":".join(textwrap.wrap(h, 2))
    h = "<wbr>".join(textwrap.wrap(h, 48))
    return f"<span class='mono'>{h}</span>"


@functools.cache
def getnoinput():
    return htmltop() + msgs["noinput"] + htmlbottom()


def gethtml(mykey):
    checks = [*badkeys.defaultchecks.keys(), "rsabias"]

    ret = badkeys.detectandcheck(mykey, checks=checks, keyrecover=True)

    myhtml = htmltop()

    if ret["type"] == "hybrid":
        myhtml += "<p class='center'>This is a hybrid key!</p>"
        myhtml += "<p class='center'><b>Results for first key</b></p>"
        myhtml += ret2key(ret["results"][0])
        myhtml += "<p class='center'><b>Results for second key</b></p>"
        myhtml += ret2key(ret["results"][1])
    else:
        myhtml += ret2key(ret)

    myhtml += htmlbottom()
    return myhtml


def ret2key(ret):
    myhtml = ""
    warningmsgs = ""

    if ret["type"] == "unknown":
        myhtml += "Unsupported key type"
        return myhtml
    if ret["type"] == "notfound":
        myhtml += "No key found"
        return myhtml
    if ret["type"] == "unparseable":
        myhtml += "Unparseable key"
        return myhtml

    for r, rr in ret["results"].items():
        if r == "rsabias":
            if "subtest" in rr and rr["subtest"] == "vanity":
                warningmsgs += msgs["vanity"]
            else:
                warningmsgs += msgs["rsabias"]
            continue
        myhtml += "<div class='container'>"
        myhtml += "<p class='center'>"
        myhtml += "<img src='/img/block.svg' alt='broken' width='50'><br>"

        myhtml += "This key is insecure!<br>"

        # use more specific subtest message is available, generic if not
        if "subtest" in rr and rr["subtest"] in msgs:
            myhtml += msgs[rr["subtest"]]
        elif r in msgs:
            myhtml += msgs[r]
        elif r in msgs:
            myhtml += msgs[r]
        else:
            myhtml += f"{r} vulnerability!"

        if r == "blocklist":

            if "lookup" in rr:
                niceurl, rawurl = badkeys.allkeys.urllookup(
                    rr["blid"], rr["lookup"]
                )
                if niceurl:
                    myhtml += printblkey(rawurl, niceurl)
                else:
                    myhtml += "<br>It is a new key that is not in our URL lookup database yet."

        res = ret["results"][r]
        if "privatekey" in res:
            myhtml += ("</p><p class='center'>We can calculate the private key:<br>"
                       "<textarea disabled='disabled' class='keyout'>"
                       f"{res['privatekey']}</textarea>")

        myhtml += "</p></div>"

    if ret["type"] == "rsa":
        if ret["bits"] < 2048:
            warningmsgs += msgs["below2048"]
        if (ret["bits"] % 8) != 0:
            warningmsgs += msgs["not8x"]
        elif ret["bits"] not in {512, 768, 1024, 2048, 3072, 4096, 8192}:
            warningmsgs += msgs["unusualsize"]
        if ret["e"] == 3:
            warningmsgs += msgs["exponent3"]
        elif ret["e"] != 65537:
            warningmsgs += msgs["enot65537"]

    if ret["type"] == "dsa":
        warningmsgs += msgs["dsa"]

    if warningmsgs != "":
        myhtml += "<div class='container'>"
        myhtml += "<p class='center'>"
        myhtml += "<img src='/img/warning.svg' alt='warning' width='50'><br>"
        myhtml += "There are warnings about this key.<br>"
        myhtml += warningmsgs
        myhtml += "</p></div>"

    if not ret["results"] and warningmsgs == "" and ret["type"] != "unsupported":
        myhtml += "<p class='center'>"
        myhtml += "<img src='/img/ok.svg' alt='OK' width='50'><br>"
        myhtml += "This key is not affected by any of the vulnerabilities that we can detect!<br>"
        myhtml += "</p>"

    if ret["type"] == "unsupported":
        myhtml += "<div class='container'>"
        myhtml += "<p class='center'>"
        myhtml += "<img src='/img/warning.svg' alt='warning' width='50'><br>"
        myhtml += "This is an unsupported key type.<br>"
        myhtml += "</p></div>"

    if ret["type"] == "rsa":
        myhtml += "<table><tr><td>Key type</td><td>RSA</td></tr>"
        myhtml += f"<tr><td>bits</td><td>{ret['bits']}</td></tr>"
        myhtml += f"<tr><td>e</td><td>{fancyhex(ret['e'])}"
        if ret["e"] < 100000:
            myhtml += f" (decimal {ret['e']})"
        myhtml += "</td></tr>"
        myhtml += f"<tr><td>N</td><td>{fancyhex(ret['n'])}"
    elif ret["type"] == "ec":
        myhtml += "<table><tr><td>Key type</td><td>Elliptic Curve</td></tr>"
        if "curve" in ret:
            myhtml += f"<tr><td>Curve</td><td>{ret['curve']}"
        if "pub" in ret:
            myhtml += f"<tr><td>Public key</td><td>{fancyhex(ret['pub'])}"
        else:
            myhtml += f"<tr><td>Public key (x)</td><td>{fancyhex(ret['x'])}"
    elif ret["type"] == "dsa":
        myhtml += "<table><tr><td>Key type</td><td>DSA</td></tr>"
    else:
        myhtml += f"<table><tr><td>Key type</td><td>{ret['type']}</td></tr>"

    if "spkisha256" in ret:
        myhtml += "<tr><td>SPKI&nbsp;SHA256<br><span class='small'>"
        myhtml += f"(<a href='https://crt.sh?spkisha256={ret['spkisha256']}'>search on crt.sh</a>)"
        myhtml += f"</span></td><td>{ret['spkisha256']}</td></tr>"
    myhtml += "</table>"

    return myhtml
