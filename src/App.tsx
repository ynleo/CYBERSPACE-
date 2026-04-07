import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { BrowserRouter, Route, Routes } from "react-router-dom";
import { Toaster as Sonner } from "@/components/ui/sonner";
import { Toaster } from "@/components/ui/toaster";
import { TooltipProvider } from "@/components/ui/tooltip";
import { DashboardLayout } from "@/components/DashboardLayout";
import Index from "./pages/Index";
import PasswordChecker from "./pages/PasswordChecker";
import PhishingDetector from "./pages/PhishingDetector";
import EncryptionTool from "./pages/EncryptionTool";
import SecurityCheck from "./pages/SecurityCheck";
import AiAssistant from "./pages/AiAssistant";
import ThreatAnalyzer from "./pages/ThreatAnalyzer";
import NotFound from "./pages/NotFound";

const queryClient = new QueryClient();

const App = () => (
  <QueryClientProvider client={queryClient}>
    <TooltipProvider>
      <Toaster />
      <Sonner />
      <BrowserRouter>
        <DashboardLayout>
          <Routes>
            <Route path="/" element={<Index />} />
            <Route path="/password-checker" element={<PasswordChecker />} />
            <Route path="/phishing-detector" element={<PhishingDetector />} />
            <Route path="/encryption-tool" element={<EncryptionTool />} />
            <Route path="/security-check" element={<SecurityCheck />} />
            <Route path="/ai-assistant" element={<AiAssistant />} />
            <Route path="/threat-analyzer" element={<ThreatAnalyzer />} />
            <Route path="*" element={<NotFound />} />
          </Routes>
        </DashboardLayout>
      </BrowserRouter>
    </TooltipProvider>
  </QueryClientProvider>
);

export default App;
