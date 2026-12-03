const API_BASE_URL = "http://127.0.0.1:5000/api";

async function requestOTP(email) {
    const res = await fetch(`${API_BASE_URL}/forgot-password`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email })
    });
    return res.json();
}

async function verifyOTP(email, otp) {
    const res = await fetch(`${API_BASE_URL}/verify-otp`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, otp })
    });
    return res.json();
}

async function resetPassword(email, otp, new_password) {
    const res = await fetch(`${API_BASE_URL}/reset-password`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, otp, new_password })
    });
    return res.json();
}

async function loadStudents() {
    const res = await fetch(`${API_BASE_URL}/students`);
    const data = await res.json();
    return data.data;
}

async function loadPlacements() {
    const res = await fetch(`${API_BASE_URL}/placements`);
    const data = await res.json();
    return data.data;
}

async function applyJob(studentId, jobId) {
    const res = await fetch(`${API_BASE_URL}/placements/apply`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ student_id: studentId, job_id: jobId })
    });
    return res.json();
}

async function loadPerformanceInsights(studentId) {
    const res = await fetch(`${API_BASE_URL}/performance/${studentId}`);
    const data = await res.json();
    return data.data;
}