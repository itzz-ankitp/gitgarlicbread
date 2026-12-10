import { lazy, Suspense, type ReactNode } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { HOME, useAuth, type User } from "./auth";
import { Shell } from "./components/Shell";
import { Loading } from "./components/ui";
import Landing from "./pages/Landing";
import Login from "./pages/Login";

const AdminOverview = lazy(() => import("./pages/admin/Overview"));
const AdminExams = lazy(() => import("./pages/admin/Exams"));
const AdminExam = lazy(() => import("./pages/admin/ExamDetail"));
const AdminCentres = lazy(() => import("./pages/admin/Centres"));
const AdminPeople = lazy(() => import("./pages/admin/People"));
const Audit = lazy(() => import("./pages/admin/Audit"));
const Setter = lazy(() => import("./pages/setter/Questions"));
const Reviewer = lazy(() => import("./pages/reviewer/Queue"));
const Trustee = lazy(() => import("./pages/trustee/Requests"));
const TrusteeHistory = lazy(() => import("./pages/trustee/History"));
const Centre = lazy(() => import("./pages/centre/Terminal"));
const Cases = lazy(() => import("./pages/investigator/Cases"));
const CaseDetail = lazy(() => import("./pages/investigator/CaseDetail"));
const Report = lazy(() => import("./pages/investigator/Report"));
const SecOverview = lazy(() => import("./pages/sentinel/Overview"));
const SecRf = lazy(() => import("./pages/sentinel/Rf"));
const SecCustody = lazy(() => import("./pages/sentinel/Custody"));
const SecTransit = lazy(() => import("./pages/sentinel/Transit"));
const SecDevices = lazy(() => import("./pages/sentinel/Devices"));
const SecLab = lazy(() => import("./pages/sentinel/Lab"));
const SecIncidents = lazy(() => import("./pages/sentinel/Incidents"));

function Guard({ roles, children }: { roles: User["role"][]; children: ReactNode }) {
  const { user, loading } = useAuth();
  if (loading) return <Loading label="Verifying session" />;
  if (!user) return <Navigate to="/login" replace />;
  if (!roles.includes(user.role)) return <Navigate to={HOME[user.role]} replace />;
  return (
    <Shell>
      <Suspense fallback={<Loading />}>{children}</Suspense>
    </Shell>
  );
}

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<Landing />} />
      <Route path="/login" element={<Login />} />
      <Route path="/app/admin" element={<Guard roles={["ADMIN"]}><AdminOverview /></Guard>} />
      <Route path="/app/admin/exams" element={<Guard roles={["ADMIN"]}><AdminExams /></Guard>} />
      <Route path="/app/admin/exams/:id" element={<Guard roles={["ADMIN"]}><AdminExam /></Guard>} />
      <Route path="/app/admin/centres" element={<Guard roles={["ADMIN"]}><AdminCentres /></Guard>} />
      <Route path="/app/admin/people" element={<Guard roles={["ADMIN"]}><AdminPeople /></Guard>} />
      <Route path="/app/audit" element={<Guard roles={["ADMIN", "INVESTIGATOR"]}><Audit /></Guard>} />
      <Route path="/app/setter" element={<Guard roles={["SETTER"]}><Setter /></Guard>} />
      <Route path="/app/reviewer" element={<Guard roles={["REVIEWER"]}><Reviewer /></Guard>} />
      <Route path="/app/trustee" element={<Guard roles={["TRUSTEE"]}><Trustee /></Guard>} />
      <Route path="/app/trustee/history" element={<Guard roles={["TRUSTEE"]}><TrusteeHistory /></Guard>} />
      <Route path="/app/centre" element={<Guard roles={["CENTRE"]}><Centre /></Guard>} />
      <Route path="/app/investigator" element={<Guard roles={["INVESTIGATOR"]}><Cases /></Guard>} />
      <Route path="/app/investigator/cases/:id" element={<Guard roles={["INVESTIGATOR"]}><CaseDetail /></Guard>} />
      <Route path="/app/investigator/analyses/:id" element={<Guard roles={["INVESTIGATOR"]}><Report /></Guard>} />
      <Route path="/app/sentinel" element={<Guard roles={["ADMIN"]}><SecOverview /></Guard>} />
      <Route path="/app/sentinel/rf" element={<Guard roles={["ADMIN"]}><SecRf /></Guard>} />
      <Route path="/app/sentinel/custody" element={<Guard roles={["ADMIN", "INVESTIGATOR"]}><SecCustody /></Guard>} />
      <Route path="/app/sentinel/transit" element={<Guard roles={["ADMIN"]}><SecTransit /></Guard>} />
      <Route path="/app/sentinel/devices" element={<Guard roles={["ADMIN"]}><SecDevices /></Guard>} />
      <Route path="/app/sentinel/lab" element={<Guard roles={["ADMIN"]}><SecLab /></Guard>} />
      <Route path="/app/sentinel/incidents" element={<Guard roles={["ADMIN", "INVESTIGATOR"]}><SecIncidents /></Guard>} />
      <Route path="/app" element={<HomeRedirect />} />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}

function HomeRedirect() {
  const { user, loading } = useAuth();
  if (loading) return <Loading />;
  return <Navigate to={user ? HOME[user.role] : "/login"} replace />;
}
