import { Lock } from "lucide-react";

const EncryptionTool = () => (
  <div className="space-y-4">
    <h1 className="text-2xl font-bold flex items-center gap-3 text-foreground">
      <Lock className="h-6 w-6 text-primary" />
      Encryption Tool
    </h1>
    <div className="rounded-lg border border-dashed border-border bg-card/50 p-12 text-center">
      <p className="text-muted-foreground text-sm font-mono">// Tool coming soon</p>
    </div>
  </div>
);

export default EncryptionTool;
