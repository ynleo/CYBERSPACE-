import { useState } from "react";
import { Lock, Unlock, Info, ArrowRight } from "lucide-react";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Slider } from "@/components/ui/slider";

function caesarShift(text: string, shift: number): { result: string; steps: string[] } {
  const steps: string[] = [];
  const result = text
    .split("")
    .map((ch) => {
      const code = ch.charCodeAt(0);
      if (code >= 65 && code <= 90) {
        const shifted = String.fromCharCode(((code - 65 + shift + 26) % 26) + 65);
        steps.push(`${ch} → ${shifted}`);
        return shifted;
      }
      if (code >= 97 && code <= 122) {
        const shifted = String.fromCharCode(((code - 97 + shift + 26) % 26) + 97);
        steps.push(`${ch} → ${shifted}`);
        return shifted;
      }
      return ch;
    })
    .join("");
  return { result, steps };
}

const EDUCATION = [
  {
    title: "What is Caesar Cipher?",
    body: "Caesar cipher is one of the oldest known encryption techniques, used by Julius Caesar to protect military messages. Each letter is shifted by a fixed number of positions in the alphabet.",
  },
  {
    title: "Why hackers used simple encryption",
    body: "Early ciphers were effective because few people understood the concept of shifting letters. In a world without computers, even a simple shift was enough to hide meaning from most readers.",
  },
  {
    title: "Why modern encryption is stronger",
    body: "Today, algorithms like AES and RSA use complex mathematical operations with keys that are billions of characters long, making brute-force attacks practically impossible — unlike Caesar cipher which has only 25 possible shifts.",
  },
];

const EncryptionTool = () => {
  const [text, setText] = useState("");
  const [shift, setShift] = useState(3);
  const [output, setOutput] = useState<{
    result: string;
    steps: string[];
    mode: "encrypt" | "decrypt";
  } | null>(null);

  const handle = (mode: "encrypt" | "decrypt") => {
    const s = mode === "encrypt" ? shift : -shift;
    const { result, steps } = caesarShift(text, s);
    setOutput({ result, steps, mode });
  };

  return (
    <div className="space-y-6 max-w-2xl">
      <div className="space-y-1">
        <h1 className="text-2xl font-bold flex items-center gap-3 text-foreground">
          <Lock className="h-6 w-6 text-primary" />
          Encryption Tool — Caesar Cipher
        </h1>
        <p className="text-muted-foreground text-sm">
          Encrypt or decrypt text using the classic Caesar cipher and learn how encryption works.
        </p>
      </div>

      {/* Input */}
      <div className="rounded-lg border border-border bg-card p-5 space-y-4">
        <div className="space-y-2">
          <Label htmlFor="enc-input">Message</Label>
          <Input
            id="enc-input"
            placeholder="Enter text, e.g. hello world"
            value={text}
            onChange={(e) => setText(e.target.value)}
            className="font-mono bg-muted border-border"
          />
        </div>

        <div className="space-y-2">
          <Label>Shift: {shift}</Label>
          <Slider
            min={1}
            max={25}
            step={1}
            value={[shift]}
            onValueChange={([v]) => setShift(v)}
            className="w-48"
          />
        </div>

        <div className="flex gap-2">
          <Button onClick={() => handle("encrypt")} disabled={!text}>
            <Lock className="h-4 w-4 mr-1" /> Encrypt
          </Button>
          <Button variant="secondary" onClick={() => handle("decrypt")} disabled={!text}>
            <Unlock className="h-4 w-4 mr-1" /> Decrypt
          </Button>
        </div>

        {/* Result */}
        {output && (
          <div className="space-y-4 animate-in fade-in slide-in-from-top-2 duration-300">
            <div className="rounded-lg border border-primary/30 bg-primary/10 p-4 space-y-1">
              <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                {output.mode === "encrypt" ? "Encrypted" : "Decrypted"} Result
              </p>
              <p className="text-lg font-mono text-foreground break-all">{output.result}</p>
            </div>

            {/* Step-by-step */}
            <div className="rounded-md border border-border bg-muted/50 p-3 space-y-2">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                Step-by-Step
              </h3>
              <p className="text-sm text-foreground">
                Each letter was shifted{" "}
                <span className="text-primary font-semibold">
                  {output.mode === "encrypt" ? "forward" : "backward"}
                </span>{" "}
                by {shift} position{shift !== 1 ? "s" : ""} in the alphabet.
              </p>
              <div className="flex flex-wrap gap-2 mt-1">
                {output.steps.map((s, i) => (
                  <span
                    key={i}
                    className="inline-flex items-center gap-1 rounded bg-secondary px-2 py-0.5 text-xs font-mono text-secondary-foreground"
                  >
                    {s}
                  </span>
                ))}
              </div>
            </div>

            {/* Security note */}
            <div className="rounded-md border border-border bg-muted/50 p-3 space-y-1">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground flex items-center gap-1.5">
                <Info className="h-3.5 w-3.5" /> Security Note
              </h3>
              <p className="text-sm text-foreground">
                Caesar cipher is a basic encryption method used to hide information. It is not
                secure for modern systems but helps understand how encryption works.
              </p>
            </div>
          </div>
        )}
      </div>

      {/* Education */}
      <div className="rounded-lg border border-border bg-card p-5 space-y-4">
        <h2 className="text-sm font-semibold text-foreground flex items-center gap-2">
          <Info className="h-4 w-4 text-primary" />
          Learn About Encryption
        </h2>
        {EDUCATION.map((item, i) => (
          <div key={i} className="space-y-1">
            <h3 className="text-sm font-medium text-foreground flex items-center gap-1.5">
              <ArrowRight className="h-3 w-3 text-primary" />
              {item.title}
            </h3>
            <p className="text-sm text-muted-foreground pl-5">{item.body}</p>
          </div>
        ))}
      </div>
    </div>
  );
};

export default EncryptionTool;
